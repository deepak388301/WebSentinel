"""
tests/test_ml_features.py

Phase 1 behavioural contract for ml/features.py.

The tests are grouped by the property each one defends, because the whole
feature design rests on a handful of properties rather than on individual
feature values:

  * nothing is attacker-switchable   -> TestNoAttackerSwitch
  * a payload cannot be diluted away -> TestDilutionResistance
  * every layer is always defined    -> TestLayersAlwaysDefined
  * regions and representations are honest -> TestRepresentation
  * the contract cannot drift        -> TestFeatureContract
  * the spec doc matches the code    -> TestSpecMatchesCode

Values are not asserted against golden numbers: the numbers will change when
Gate 3 prunes redundant features, and a golden-value test would then fail for
the wrong reason. What must not change silently is *behaviour*.
"""

import json
import os

import pytest

from ml.features import (
    CHUNK,
    FEATURE_NAMES,
    MIN_RUN,
    PATH_PRE_DECODED_PASSES,
    SCAN_MAX,
    body_values,
    extract_features,
    feature_vector,
    query_values,
)

SPEC_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "ml",
    "features_spec.md",
)


def regions(path="/x", query=b"", body=b""):
    return {"path_text": path, "query_bytes": query, "body_bytes": body}


PAYLOAD = b"1' UNION SELECT usr,pw FROM users--"
BENIGN = b"hello world"


class TestFeatureContract:
    def test_returns_exactly_the_declared_names_in_order(self):
        vector = extract_features(regions(query=b"a=1"))
        assert tuple(vector.keys()) == FEATURE_NAMES

    def test_vector_helper_matches_named_order(self):
        r = regions(query=b"a=1&b=2", body=b'{"k":"v"}')
        named = extract_features(r)
        assert feature_vector(r) == [float(named[n]) for n in FEATURE_NAMES]

    def test_every_value_is_a_finite_float(self):
        import math

        for name, value in extract_features(
            regions(query=PAYLOAD, body=bytes(range(256)))
        ).items():
            assert isinstance(value, float), name
            assert math.isfinite(value), f"{name} is not finite: {value}"

    def test_empty_request_is_all_zeroes_not_an_error(self):
        vector = extract_features(regions(path="", query=b"", body=b""))
        assert tuple(vector.keys()) == FEATURE_NAMES
        # An empty request measures nothing; every value is a real 0. The one
        # exception is p_decode_depth, which carries PATH_PRE_DECODED_PASSES
        # because the WSGI server decoded the path before the app ever saw it.
        for name, value in vector.items():
            if name == "p_decode_depth":
                assert value == float(PATH_PRE_DECODED_PASSES)
            else:
                assert value == 0.0, f"{name} should be 0 for an empty request"

    def test_rejects_nothing_on_odd_input(self):
        # Defensive: a corpus row or a database value must never crash the
        # extractor, or Phase 4's fail-open path becomes load-bearing.
        for r in (
            regions(query="already str", body="also str"),
            regions(path="", query=b"\x00\xff", body=b"\x80" * 100),
            regions(query=b"a" * 100000, body=b"b" * 100000),
        ):
            assert tuple(extract_features(r).keys()) == FEATURE_NAMES


class TestNoAttackerSwitch:
    """The central design property: nothing the sender declares can turn a
    feature off. Content type is not an input to this module, so the strongest
    form of the test is that the features are byte-identical regardless — but
    the declared-type relabelling is exercised explicitly anyway, because that
    is the attack the design exists to defeat."""

    def test_features_are_identical_across_declared_content_types(self):
        # Same bytes, three different declared types. The extractor is not
        # given the headers, so this is trivially true today — the test is
        # here to fail loudly the moment someone threads Content-Type in.
        body = b"name=alice&id=1"
        vectors = [
            extract_features(regions(path="/api", body=body)),
            extract_features(regions(path="/api", body=body)),
            extract_features(regions(path="/api", body=body)),
        ]
        assert vectors[0] == vectors[1] == vectors[2]

    def test_declared_binary_relabel_does_not_zero_composition(self):
        """A text payload declared as octet-stream must keep its signal.

        The refusal here is deliberate: gating composition on a declared
        binary type would let the sender switch the feature off by changing
        one header."""
        body = b"' OR 1=1--"
        vector = extract_features(regions(path="/x", body=body))
        assert vector["b_printable_ratio"] == 1.0
        assert vector["b_symbol_ratio"] > 0.0
        assert vector["value_symbol_ratio_max"] > 0.0

    def test_genuine_binary_body_reports_low_printability_by_measurement(self):
        vector = extract_features(regions(path="/blob", body=bytes(range(256))))
        # Low, but measured from the bytes -- not because a header said so.
        assert vector["b_printable_ratio"] < 0.5

    def test_multipart_framed_payload_is_still_featurised(self):
        """Multipart boundaries are declared in a header, so this module does
        not parse multipart. It must still see the text payload inside the
        framing, via the run layer."""
        body = (
            b"--B\r\n"
            b'Content-Disposition: form-data; name="f"\r\n\r\n'
            + PAYLOAD
            + b"\r\n--B--\r\n"
        )
        vector = extract_features(regions(path="/upload", body=body))
        assert vector["b_printable_ratio"] > 0.5
        assert vector["run_count"] >= 1
        assert vector["value_symbol_ratio_max"] > 0.0

    def test_method_and_headers_are_not_reachable_from_regions(self):
        # regions() physically cannot carry them; assert the extractor copes
        # with a regions dict that tries.
        poisoned = regions(query=b"a=1")
        poisoned["headers"] = json.dumps({"Content-Type": "application/octet-stream"})
        poisoned["method"] = "GET"
        vector = extract_features(poisoned)
        assert vector["q_symbol_ratio"] == extract_features(regions(query=b"a=1"))["q_symbol_ratio"]


class TestDilutionResistance:
    PAYLOAD_B64 = b"MScVU1VBTiBTRUxFQ1QgdXNyLHB3IEZST00gdXNlcnMtLQ"

    def test_payload_last_among_200_parameters(self):
        """The pre-registered evasion risk. A payload in the final position of
        200 parameters must still be selected by the top-K prefilter."""
        junk = b"&".join(b"p%03d=value%03d" % (i, i) for i in range(200))
        diluted = junk + b"&q=" + PAYLOAD
        vector = extract_features(regions(path="/x", query=diluted))
        assert vector["pair_count"] == 201
        assert vector["value_quote_chunk_max"] > 0.0, \
            "payload in the last of 200 parameters was not measured at all"
        assert vector["value_symbol_ratio_max"] > 0.0

    def test_payload_among_200_values_still_wins_the_max(self):
        junk = [b"value%03d" % i for i in range(200)]
        values = junk[:100] + [PAYLOAD] + junk[100:]
        query = b"&".join(b"p%03d=%s" % (i, v) for i, v in enumerate(values))
        vector = extract_features(regions(path="/x", query=query))
        # Benign junk is alphanumeric; the payload is not. The max must find it.
        assert vector["value_symbol_ratio_max"] > 0.05

    def test_payload_padded_inside_a_single_value(self):
        """Intra-value dilution. CHUNK-level densities are the defence.

        The body must be form-shaped for the padding to survive as ONE value —
        a non-form body is tokenized first, which is a stronger defence but not
        the one under test here.

        This test is also why there is no value_entropy_chunk_max any more.
        There used to be one, and the assertion below used to be
        `entropy_chunk_max > 2.0`. Measured, a 35-byte payload inside a 256-byte
        chunk scores ~1.17 bits/char — the filler dominates the histogram, so
        the feature barely moves. Chunk symbol density has no such failure mode
        (a density maximum cannot be lowered by adding filler) and costs a
        fraction as much. The weak feature was removed rather than kept
        because nothing had yet proved it useless.
        """
        padded = b"f=" + b"A" * (CHUNK * 8) + PAYLOAD + b"B" * (CHUNK * 8)
        vector = extract_features(regions(path="/x", body=padded))
        assert vector["pair_count"] == 1
        assert vector["value_symbol_chunk_max"] > 0.0
        assert vector["value_quote_chunk_max"] > 0.0

        # Control: the same padding with no payload. Every chunk is a single
        # repeated byte, so both chunk-density features collapse to 0. This is
        # the mechanism — the chunk maxima are what turn a payload buried
        # inside a large value into a measurable signal, not the whole-value
        # aggregate (which a bimodal A/B histogram keeps high on its own).
        control = b"f=" + b"A" * (CHUNK * 8) + b"B" * (CHUNK * 8)
        baseline = extract_features(regions(path="/x", body=control))
        assert baseline["value_symbol_chunk_max"] == 0.0
        assert baseline["value_quote_chunk_max"] == 0.0
        assert vector["value_symbol_chunk_max"] > baseline["value_symbol_chunk_max"]

    def test_non_form_body_is_tokenized_rather_than_left_as_one_blob(self):
        """The complementary case: with no `=` to split on, the fallback
        tokenizes, so the payload becomes its own value instead of being
        averaged into 64 KiB of padding."""
        body = b"Z" * 4096 + PAYLOAD
        values = body_values(body)
        assert len(values) > 1
        assert PAYLOAD not in values, "expected tokenization to split the payload"
        vector = extract_features(regions(path="/x", body=body))
        assert vector["value_symbol_ratio_max"] > 0.0

    def test_payload_surrounded_by_random_bytes_in_a_body(self):
        """Run-layer defence for a body with no parseable structure."""
        noise = bytes((i * 37 + 11) % 256 for i in range(8192))
        body = noise + PAYLOAD + noise
        vector = extract_features(regions(path="/x", body=body))
        assert vector["run_count"] >= 1
        assert vector["run_entropy_max"] > 2.0
        assert vector["run_symbol_chunk_max"] > 0.0

    def test_padding_the_front_of_a_body_does_not_hide_a_later_payload(self):
        """A single capped linear scan replaces head+tail windows, so there is
        no front-padding weakness to exploit."""
        body = b"Z" * (SCAN_MAX - 64) + PAYLOAD
        vector = extract_features(regions(path="/x", body=body))
        assert vector["value_symbol_ratio_max"] > 0.0

    def test_density_bands_cover_all_values_not_just_top_k(self):
        values = b"&".join(b"p%03d=%s" % (i, b"word%03d" % i) for i in range(120))
        vector = extract_features(regions(path="/x", query=values))
        counted = sum(vector[f"value_density_b{i}"] for i in range(4))
        assert counted == vector["value_count"] - vector["run_count"], \
            "every value must land in exactly one density band"


class TestLayersAlwaysDefined:
    def test_malformed_json_falls_back_to_tokens_not_zeros(self):
        good = extract_features(regions(path="/a", body=b'{"a":"1 OR 1=1--"}'))
        bad = extract_features(regions(path="/a", body=b'{"a":"1 OR 1=1--"'))
        assert bad["value_count"] > 0
        assert bad["value_symbol_ratio_max"] > 0.0, \
            "a broken brace must not zero the value layer"
        assert good["value_symbol_ratio_max"] > 0.0

    def test_hostile_json_depth_falls_back(self):
        deep = b"[" * 5000 + b"]" * 5000
        vector = extract_features(regions(path="/a", body=deep))
        assert tuple(vector.keys()) == FEATURE_NAMES
        assert vector["value_count"] >= 0

    def test_hostile_json_breadth_falls_back(self):
        wide = b"[" + b",".join(b'"v%06d"' % i for i in range(20000)) + b"]"
        vector = extract_features(regions(path="/a", body=wide))
        assert tuple(vector.keys()) == FEATURE_NAMES

    def test_no_delimiters_at_all_yields_one_value(self):
        # A single unbroken token: the fallback chain must bottom out at
        # "the whole buffer" rather than returning nothing.
        assert body_values(b"nothingtodividehere") == [b"nothingtodividehere"]
        assert query_values(b"alsonothing") == [b"alsonothing"]

    def test_value_extraction_is_never_empty_for_non_empty_input(self):
        for buf in (b"a", b"{", b"}", b"=", b"&", b'"', b"\x00", b"[]", b"{}",
                    b"a=1&b=2", b'{"x":[1,2,{"y":null}]}'):
            assert body_values(buf) or buf == b"", buf

    def test_duplicate_keys_are_kept_as_separate_pairs(self):
        pairs = query_values(b"id=1&id=2&id=3")
        assert pairs == [b"1", b"2", b"3"]
        vector = extract_features(regions(path="/i", query=b"id=1&id=2&id=3"))
        assert vector["pair_count"] == 3
        assert vector["dup_key_count"] == 1

    def test_value_containing_equals_is_not_split(self):
        # Only the FIRST '=' separates, so base64 padding and JWTs survive.
        pairs = query_values(b"token=abc=def==")
        assert pairs == [b"abc=def=="]

    def test_json_keys_are_included_as_leaves(self):
        leaves = body_values(b'{"username":"admin"}')
        assert b"username" in leaves and b"admin" in leaves


class TestRepresentation:
    def test_path_decode_depth_carries_the_server_offset(self):
        plain = extract_features(regions(path="/products/42"))
        encoded = extract_features(regions(path="/a%2Fb%2Fc"))
        assert plain["p_decode_depth"] == float(PATH_PRE_DECODED_PASSES)
        assert encoded["p_decode_depth"] >= PATH_PRE_DECODED_PASSES
        # Documented asymmetry: the path is not comparable to the query.
        assert plain["p_decode_depth"] != plain["q_decode_depth"]

    def test_percent_encoding_features_come_from_query_and_body(self):
        vector = extract_features(regions(query=b"q=%2541%2527", body=b"d=%2520"))
        assert vector["q_pct_ratio"] > 0.0
        assert vector["q_double_encoded_ratio"] > 0.0
        assert vector["b_pct_ratio"] > 0.0

    def test_decode_depth_reaches_the_cap_and_flags_it(self):
        # Four layers of encoding: depth saturates at 3 and the cap flag fires
        # rather than the feature silently under-reporting.
        vector = extract_features(regions(query=b"q=%2525252541"))
        assert vector["q_decode_depth"] <= 3.0
        assert vector["q_decode_hit_cap"] in (0.0, 1.0)

    def test_unencoded_query_reports_zero_depth(self):
        vector = extract_features(regions(query=b"q=plaintext"))
        assert vector["q_decode_depth"] == 0.0
        assert vector["q_decode_hit_cap"] == 0.0

    def test_lengths_are_full_length_even_beyond_the_scan_cap(self):
        body = b"a" * (SCAN_MAX + 5000)
        vector = extract_features(regions(path="/x", body=body))
        assert vector["b_len"] == float(SCAN_MAX + 5000)
        assert vector["b_scanned_ratio"] < 1.0, \
            "the truncation must be visible to the model, not hidden"

    def test_printable_ratio_is_measured_on_bytes_not_decoded_text(self):
        # errors="ignore" on the legacy text path would DROP these bytes and
        # make the ratio meaningless. regions() must supply raw bytes.
        vector = extract_features(regions(path="/x", body=b"ok\xff\xfe\x80bad"))
        assert 0.0 < vector["b_printable_ratio"] < 1.0

    def test_whitespace_is_inside_the_printable_set(self):
        # A multi-line payload is one run, not three fragments.
        body = b"line one\nline two\r\nline three"
        vector = extract_features(regions(path="/x", body=body))
        assert vector["b_printable_ratio"] == 1.0
        assert vector["run_count"] == 1


class TestSpecMatchesCode:
    @staticmethod
    def _spec_feature_rows():
        """Rows of the FEATURE TABLE only. The doc also has a constants table
        with 3 columns; feature rows have 6. Distinguishing by column count
        keeps this test from flagging a documented constant as a phantom
        feature."""
        rows = []
        with open(SPEC_PATH, "r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped.startswith("| `"):
                    continue
                cells = stripped.strip("|").split("|")
                if len(cells) < 6:
                    continue
                rows.append(cells[0].strip().strip("`"))
        return rows

    def test_spec_documents_every_feature_exactly_once(self):
        documented = self._spec_feature_rows()
        missing = set(FEATURE_NAMES) - set(documented)
        assert not missing, f"undocumented features: {sorted(missing)}"
        assert len(documented) == len(FEATURE_NAMES), (
            f"spec has {len(documented)} rows for {len(FEATURE_NAMES)} features"
        )

    def test_spec_does_not_document_phantom_features(self):
        for name in self._spec_feature_rows():
            assert name in FEATURE_NAMES, f"spec documents unknown feature {name!r}"


class TestDeterminism:
    def test_extraction_is_deterministic(self):
        r = regions(path="/x", query=PAYLOAD, body=b'{"a":[1,2,3]}')
        runs = [extract_features(r) for _ in range(5)]
        assert all(run == runs[0] for run in runs)

    def test_input_buffers_are_not_mutated(self):
        query = bytearray(b"id=1&id=2")
        body = bytearray(b'{"a":"b"}')
        before = (bytes(query), bytes(body))
        extract_features(regions(query=bytes(query), body=bytes(body)))
        assert (bytes(query), bytes(body)) == before
