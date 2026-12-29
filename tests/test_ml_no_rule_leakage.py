"""
tests/test_ml_no_rule_leakage.py

The no-leakage guard, enforced mechanically rather than by convention.

The first ML experiment is only meaningful if the model learns from the
request itself. The moment a rule's output — or the preprocessing that
exists to feed a rule — reaches the feature vector, the experiment measures
how well the model reproduces WebSentinel's own signatures, and the answer
to "does ML add information the rules lack" becomes predetermined.

Three ways that leakage happens, and the check for each:

  1. Importing rule code.        -> AST scan of every module in ml/
  2. Copying a signature.        -> no `re` at all, and no attack keywords
  3. Reading a declared field.   -> no header/method strings in features.py

Check 2 bans `import re` outright rather than scanning for `re.compile`,
because a `re.search` with a string literal would satisfy a `re.compile`
scan while being exactly as much of a back door.
"""

import ast
import os

import pytest

ML_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ml"
)
FEATURES_PATH = os.path.join(ML_DIR, "features.py")

# Modules allowed to touch rule code, and why.
RULE_IMPORT_WHITELIST = {
    # evaluate.py must run the existing detectors to establish arm A of the
    # A/B/C comparison. That is the one legitimate consumer of rule output,
    # and it is a CONSUMER of results, never a producer of features.
    "evaluate.py",
}

# Modules allowed to import utils.normalize. None of them: it lowercases and
# strips SQL comments, which is preprocessing built to feed a signature.
NORMALIZE_BANTED = "utils.normalize"


def _ml_modules():
    for name in sorted(os.listdir(ML_DIR)):
        if name.endswith(".py"):
            yield name, os.path.join(ML_DIR, name)


def _imported_modules(path):
    """Every module name imported anywhere in the file, at any depth."""
    with open(path, "r", encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=path)

    found = set()

    class Visitor(ast.NodeVisitor):
        def visit_Import(self, node):
            for alias in node.names:
                found.add(alias.name)
            self.generic_visit(node)

        def visit_ImportFrom(self, node):
            if node.module:
                found.add(node.module)
                # `from utils import normalize` imports the submodule without
                # naming it in node.module, so record the attribute too.
                for alias in node.names:
                    found.add(f"{node.module}.{alias.name}")
            self.generic_visit(node)

    Visitor().visit(tree)
    return found


def _source(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _tree(path):
    return ast.parse(_source(path), filename=path)


def _docstring_nodes(tree):
    """Every string Constant that is a docstring, by identity.

    Docstrings legitimately discuss attacks, headers and Content-Type — that
    prose is documentation, not a code path. A checker that cannot tell the
    difference produces false positives, and a false-positive-prone guard gets
    disabled, which is worse than no guard.
    """
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        body = getattr(node, "body", None)
        if not body:
            continue
        first = body[0]
        if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)):
            found.add(id(first.value))
    return found


def _code_strings(path):
    """String literals the CODE can act on — docstrings excluded."""
    tree = _tree(path)
    docstrings = _docstring_nodes(tree)
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
    ]


def _identifiers(path):
    """Every name and attribute the code binds or reads."""
    tree = _tree(path)
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    return names


class TestNoRuleImports:
    def test_only_evaluate_may_import_detectors(self):
        for name, path in _ml_modules():
            imports = _imported_modules(path)
            touches_detectors = any(
                i == "detectors" or i.startswith("detectors.") for i in imports
            )
            if touches_detectors:
                assert name in RULE_IMPORT_WHITELIST, (
                    f"ml/{name} imports detectors. Only evaluate.py may, because "
                    "it consumes rule OUTPUT to establish arm A. Features must "
                    "come from the request."
                )

    def test_no_ml_module_imports_normalize(self):
        for name, path in _ml_modules():
            imports = _imported_modules(path)
            for imported in imports:
                assert imported != NORMALIZE_BANTED, (
                    f"ml/{name} imports {NORMALIZE_BANTED}. It lowercases and "
                    "strips /* */ comments — preprocessing built to feed a "
                    "signature. ml/features.py decodes independently."
                )

    def test_features_does_not_import_any_rule_module(self):
        imports = _imported_modules(FEATURES_PATH)
        for banned in ("detectors", "utils.normalize", "utils.risk_engine"):
            assert not any(i == banned or i.startswith(banned + ".") for i in imports)

    def test_ml_package_imports_only_stdlib_and_its_own_modules(self):
        """Catches a new dependency sneaking in that itself wraps rule logic."""
        allowed_prefixes = ("ml", "utils.request_view")
        allowed_stdlib = (
            "json", "collections", "math", "urllib", "csv", "hashlib", "os",
            "sys", "time", "statistics", "itertools", "random", "datetime",
            "typing", "threading", "argparse", "pathlib", "textwrap", "ast",
            "dataclasses", "__future__",
        )
        for name, path in _ml_modules():
            if name in RULE_IMPORT_WHITELIST:
                continue
            for imported in _imported_modules(path):
                root = imported.split(".")[0]
                if root in allowed_stdlib:
                    continue
                assert any(imported.startswith(p) for p in allowed_prefixes), (
                    f"ml/{name} imports {imported!r}, which is neither stdlib nor "
                    "an ml module. If that is deliberate, add it to the allowlist "
                    "with a reason."
                )


class TestNoRegex:
    def test_no_ml_module_imports_re(self):
        for name, path in _ml_modules():
            assert "re" not in _imported_modules(path), (
                f"ml/{name} imports `re`. Banned outright: a `re.search` with a "
                "string literal is exactly the kind of pattern-copying back door "
                "that a `re.compile` scan would miss. Use bytes.translate/split, "
                "which are also faster."
            )

    def test_features_module_has_no_alternative_regex_access(self):
        source = _source(FEATURES_PATH)
        for banned in ("import re", "compile(", "findall", "sub("):
            assert banned not in source, f"features.py contains {banned!r}"


class TestNoSignatureKeywords:
    """A keyword flag is a rule score wearing a different name, so the
    feature module may not contain attack vocabulary at all.

    Two match modes, because a naive substring scan is useless here: "select"
    appears inside "selected", and "../" needs no word boundary at all. Word
    keywords use word boundaries; punctuation keywords use plain substrings.
    Checked against non-docstring string literals only, so the module's own
    prose about what it excludes does not trip the check.
    """

    WORD_KEYWORDS = (
        "union", "select", "insert", "drop", "table", "information_schema",
        "script", "alert", "onerror", "onload", "eval", "sleep", "benchmark",
        "waitfor", "xp_cmdshell", "cmd", "powershell", "concat", "group_concat",
        "passwd", "login", "admin", "root", "system", "exec", "from", "where",
    )

    SUBSTRING_KEYWORDS = (
        "<script", "<svg", "javascript:", "etc/passwd", "boot.ini", "or 1=1",
        "../", "..\\", "%2e%2e", "alert(", "sleep(", "concat(", "drop table",
        "information_schema", "xp_cmdshell", "cmd.exe",
    )

    def test_no_attack_vocabulary_in_feature_code(self):
        literals = _code_strings(FEATURES_PATH)
        assert literals, "expected to find the code's own string literals"
        for literal in literals:
            lowered = literal.lower()
            for keyword in self.WORD_KEYWORDS:
                assert not _has_word(lowered, keyword), (
                    f"features.py contains the attack word {keyword!r} in a code "
                    f"string literal: {literal!r}. Keyword flags encode existing "
                    "signature knowledge and are excluded from Experiment A."
                )
            for keyword in self.SUBSTRING_KEYWORDS:
                assert keyword not in lowered, (
                    f"features.py contains the attack substring {keyword!r} in a "
                    f"code string literal: {literal!r}."
                )

    def test_the_keyword_list_itself_is_not_in_the_feature_module(self):
        # Guards against someone "fixing" a failure by deleting the check.
        for name in ("information_schema", "xp_cmdshell", "etc/passwd"):
            assert name not in _code_strings(FEATURES_PATH)


def _has_word(haystack: str, word: str) -> bool:
    """Substring check with word boundaries, without pulling `re` into the
    ml package's import graph (this file is a test, so `re` would be allowed
    here — but the helper keeps the intent explicit)."""
    index = haystack.find(word)
    while index != -1:
        before = haystack[index - 1] if index else " "
        after_index = index + len(word)
        after = haystack[after_index] if after_index < len(haystack) else " "
        if not before.isalnum() and not after.isalnum():
            return True
        index = haystack.find(word, index + 1)
    return False


class TestNoDeclaredFields:
    """features.py must not be able to read anything the sender declares.

    Checked against the code's string literals and bound names, not the
    module's prose — the docstring exists precisely to explain that headers
    are excluded, and must not be treated as evidence that they are read.
    """

    FORBIDDEN_SUBSTRINGS = (
        "header", "content-type", "content_type", "user_agent", "user-agent",
        "multipart/form-data", "application/octet-stream", "method",
    )

    def test_features_never_names_a_declared_field(self):
        offenders = []
        for literal in _code_strings(FEATURES_PATH):
            lowered = literal.lower()
            for banned in self.FORBIDDEN_SUBSTRINGS:
                if banned in lowered:
                    offenders.append(f"literal {literal!r} contains {banned!r}")
        for identifier in _identifiers(FEATURES_PATH):
            lowered = identifier.lower()
            for banned in self.FORBIDDEN_SUBSTRINGS:
                if banned in lowered:
                    offenders.append(f"name {identifier!r} contains {banned!r}")
        assert not offenders, (
            "features.py can reach a declared field:\n  " + "\n  ".join(offenders)
            + "\nThe feature surface is the bytes of path, query and body; a "
            "declared field is attacker-switchable."
        )

    def test_regions_contract_exposes_exactly_three_byte_regions(self):
        from utils.request_view import RequestView

        view = RequestView(
            ip="1.1.1.1", method="GET", path_text="/x",
            query_bytes=b"", body_bytes=b"",
            headers={}, user_agent="",
        )
        assert set(view.regions()) == {"path_text", "query_bytes", "body_bytes"}


class TestTheGuardCanActuallyFail:
    """A leak guard that cannot detect a leak is worse than none, because it
    buys the appearance of a control.

    Each check is run against a synthetic module that commits exactly the
    violation it is supposed to catch. If a future refactor breaks the AST
    scanning — a renamed helper, a deeper import form, a check moved to the
    wrong level — these fail instead of silently passing everything.
    """

    def _write(self, tmp_path, source):
        path = tmp_path / "ml" / "leaky.py"
        path.parent.mkdir(exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return str(path)

    def test_detects_a_detectors_import(self, tmp_path):
        path = self._write(tmp_path, "from detectors.sqli import check\n")
        assert "detectors.sqli" in _imported_modules(path)

    def test_detects_a_deep_from_import_of_a_rule_helper(self, tmp_path):
        path = self._write(tmp_path, "from utils import normalize\n")
        imports = _imported_modules(path)
        assert "utils.normalize" in imports, (
            "from utils import normalize must be caught; the submodule is named "
            "in the alias, not in node.module"
        )

    def test_detects_regex_use(self, tmp_path):
        path = self._write(tmp_path, "import re\n\nPATTERN = re.compile(r'x')\n")
        assert "re" in _imported_modules(path)

    def test_detects_a_copied_signature_as_a_literal(self, tmp_path):
        path = self._write(tmp_path, "FLAG = 'UNION SELECT'\n")
        literals = _code_strings(path)
        assert any(_has_word(l.lower(), "union") for l in literals)

    def test_detects_a_declared_field_reference(self, tmp_path):
        path = self._write(tmp_path, "def f(h):\n    return h['content-type']\n")
        offenders = [l for l in _code_strings(path) if "content-type" in l.lower()]
        assert offenders, "a Content-Type lookup must be flagged"

    def test_docstrings_are_not_mistaken_for_code(self, tmp_path):
        """The false-positive direction matters too. The extractor's own
        docstring explains at length why headers are excluded; flagging that
        would train everyone to disable the check."""
        path = self._write(
            tmp_path,
            '"""Never reads headers, content-type, or the method."""\n'
            "def f(x):\n    return x\n",
        )
        assert _code_strings(path) == [], "docstring leaked into code strings"
        identifiers = _identifiers(path)
        assert not any("header" in i for i in identifiers)

    def test_a_word_inside_another_word_is_not_a_keyword_hit(self, tmp_path):
        """`select` appears inside `selected`. A substring guard would fire on
        ordinary code and become noise."""
        path = self._write(tmp_path, "NOTE = 'top candidates selected by rank'\n")
        assert not any(_has_word(l.lower(), "select") for l in _code_strings(path))


class TestTrainServeParityIsStructural:

    def test_features_exposes_the_single_source_of_truth(self):
        import ml.features as features

        assert hasattr(features, "FEATURE_NAMES")
        assert hasattr(features, "extract_features")
        assert hasattr(features, "feature_vector")
        # No module may define a second, divergent feature list.
        assert features.FEATURE_NAMES == features._build_feature_names()
