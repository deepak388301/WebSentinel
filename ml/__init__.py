"""
ml/ — WebSentinel's experimental ML detection component.

Scope: Phases 1-4 of the ML experiment. This package is deliberately
isolated from `detectors/`. Rules decide; ML observes.

Hard constraints on this package, enforced by
tests/test_ml_no_rule_leakage.py rather than by convention:

  * only `evaluate.py` may import from `detectors`
  * `import re` is banned outright — a `re.search` with a literal would
    defeat a scan that only looks for `re.compile`
  * `utils.normalize` is banned: it lowercases and strips SQL comments, which
    is rule-side preprocessing and would smuggle signature knowledge in
  * `ml/features.py` may not contain the strings "headers", "content-type" or
    "user_agent" — the feature surface is the bytes of path, query and body

A result on synthetic data validates the pipeline. It never justifies
integration on its own. See ml/DECISION_RULE.md.
"""
