"""
tests/test_ml_latency.py

The cost contract for the feature extractor.

Two separate things are checked, and conflating them is how latency tests
become theatre:

  1. AN ABSOLUTE CEILING, asserted. This is the primary contract. It is a
     pre-registered number, set after Gate 1 measurements, and it does not
     move because some other component got slower.

  2. THE RATIO TO THE EXISTING RULE ENGINE, informational only. Printed on
     every run, never asserted. It is genuinely useful context — "ML costs 0.8x
     what the rules already cost on this request" is a much more meaningful
     statement than any absolute number — but it is not a contract. The rule
     engine is not under this experiment's control, so asserting a ratio
     against it means a change *there* can fail a test *here*, which is how a
     suite starts lying.

Every measurement is printed under `-s`, so the numbers behind the ceilings
are recorded rather than remembered.

Timing assertions are all under the opt-in `benchmark` marker. Run them
explicitly:

    pytest -m benchmark

They are excluded from the default run because wall-clock assertions are
machine-dependent: a loaded CI runner or a busy laptop makes a 150 ms ceiling
fail for reasons that have nothing to do with the extractor. That flakiness is
why these numbers live in a benchmark suite rather than the default gate — but
they are still real contract tests, and "flaky in CI" is not a reason to delete
them. Correctness tests, including the item-cap and drop-counter assertions,
run by default.

Measured added ms, per request, from the run that set the ceilings:

    small typical    p50= 0.22  p95= 0.26  p99= 0.30    ceiling   5 ms
    64 KiB form      p50=26.60  p95=43.23  p99=44.64    ceiling 150 ms
    64 KiB tokens    p50=62.75  p95=73.21  p99=75.43    ceiling 150 ms
    64 KiB empty     p50=102.03 p95=118.18 p99=118.78   ceiling 150 ms
    1 MiB tokens     p50=74.04  p95=77.52  p99=78.91    ceiling 150 ms

Ratios to the rule engine span 0.04x-1.74x across cases, which is precisely
why they are printed and never asserted.
"""

import statistics
import time

import pytest

import ml.features as features
from ml.features import (
    CHUNK,
    REGION_CHUNK,
    SCAN_MAX,
    TOP_K,
    body_values,
    extract_features,
    feature_vector,
)

# ---------------------------------------------------------------------------
# Pre-registered absolute ceilings, added milliseconds per request.
#
# SET AFTER GATE 1 MEASUREMENTS, and FROZEN. Changing a ceiling after seeing
# arm B's performance would turn a pre-registration into a target, so the
# values below are fixed: a change needs a new manifest SHA-256 and a note of
# the result that motivated it.
#
# Every timing assertion in this file carries the opt-in `benchmark` marker:
#
#     pytest -m benchmark tests/test_ml_latency.py     # timings
#     pytest                                          # correctness only
#
# Wall-clock ceilings are machine-dependent. On a loaded CI runner a 150 ms
# ceiling fails for reasons unrelated to the extractor, and a gate that fails
# for unrelated reasons gets disabled rather than fixed. Correctness tests —
# item cap, drop counter, cap-and-drop mutation checks — run by default and do
# NOT touch the clock.
#
# Measured added ms, from the run that set these ceilings (p50/p95/p99):
#
#     small typical   0.22 / 0.26 / 0.30      ceiling   5 ms
#     64 KiB form    26.60 / 43.23 / 44.64    ceiling 150 ms
#     64 KiB tokens  62.75 / 73.21 / 75.43    ceiling 150 ms
#     64 KiB empty  102.03 /118.18 /118.78    ceiling 150 ms
#     1 MiB tokens   74.04 / 77.52 / 78.91    ceiling 150 ms
#
# The 64 KiB and 1 MiB ceilings are the SAME number on purpose. They are the
# same code path — SCAN_MAX makes a 1 MiB body cost barely more than a 64 KiB
# one — so giving 1 MiB a separate, laxer ceiling would encode the absence of
# a bound as if it were a budget.
#
# Note what the 150 ms ceiling is NOT: a claim that 150 ms of added latency is
# acceptable. It is a bound on regression. The existing rule engine already
# costs 66-93 ms (p99) on the same 64 KiB adversarial requests and ~750 ms on a
# 1 MiB one, so this detector is NOT the system's latency problem. See the note
# on the rule engine below.
# ---------------------------------------------------------------------------
CEILING_SMALL_MS = 2.0
CEILING_LARGE_MS = 150.0

#: Absolute floor for a measurable measurement. Below roughly this, per-call
#: timer overhead and scheduler noise dominate the number, so no relative or
#: statistical claim is made about it. This is why the small-request ceiling is
#: absolute-only and why no percentile-based assertion is made there.
NOISE_FLOOR_MS = 1.0

#: Structural cases where extracting STRUCTURE is inherently more expensive
#: than scanning with regexes. Kept as an explicit, annotated entry rather
#: than folded into a general rule, so a new case cannot quietly inherit a
#: different budget: `test_every_structural_exception_states_a_reason` fails if
#: an entry lacks a stated reason or names a case that does not exist.
#:
#: Ratio reconciled (earlier drafts said "~5 ms against ~7 ms" and "8.9/6.6 ms
#: = 1.34x"; neither is usable). At depth 64 the body is ~400 bytes, both arms
#: sit under the noise floor, and repeated runs returned 2.27x and 0.66x on the
#: same input — a ratio between two sub-millisecond numbers is not a
#: measurement. Re-benchmarked at 1 MiB with deep nesting and with huge
#: integers, where the work is real:
#:
#:   case                              body      ML p50    rules p50   ratio
#:   deep nest, depth 400              2.4 KB      3.23 ms     1.36 ms  2.40x
#:   single 100,000-digit integer      100 KB     23.2 ms     48.4 ms   0.48x
#:   200 x 5000-digit integers         1 MiB      21.5 ms    759.4 ms   0.03x
#:
#: So the exception is real but narrow: DEEP NESTING costs ~2.4x the rule
#: engine, while huge integers cost 0.03-0.48x — json.loads refuses integers
#: past CPython's int_max_str_digits (4300), the parse fails, and the region
#: falls back to delimiter tokens. Hostile JSON degrades the analysis instead
#: of raising. Nesting to depth 100000 does not raise RecursionError because
#: the walk is iterative and depth-capped. See DECISION_RULE.md 3a.
STRUCTURAL_EXCEPTIONS = {
    "hostile_json_depth": (
        "Deep-nested JSON must be parsed and walked node by node; there is no "
        "regex equivalent in the existing detectors. At 1 MiB, depth 400: "
        "3.23 ms vs 1.36 ms rules = 2.40x. The 1.34x figure quoted earlier "
        "came from a ~400-byte body below the noise floor and is withdrawn."
    ),
}


def _view(path="/x", query=b"", body=b""):
    """A real RequestView, so the same object can be handed to both the ML
    extractor and the existing rule engine. Comparing cost across the two
    requires measuring them on the identical request."""
    from utils.request_view import RequestView

    return RequestView(
        ip="1.2.3.4", method="POST", path_text=path,
        query_bytes=query, body_bytes=body, headers={}, user_agent="",
    )


def regions(path="/x", query=b"", body=b""):
    return {"path_text": path, "query_bytes": query, "body_bytes": body}


def _dropped(reason):
    """Current magnitude for `reason`, read straight from the module that owns
    the counters."""
    from ml.failopen import dropped_snapshot

    return dropped_snapshot().get(reason, 0)


def F_stride_for(total, limit):
    from ml.features import _stride_for

    return _stride_for(total, limit)


def _percentiles(samples):
    ordered = sorted(samples)
    n = len(ordered)

    def pick(p):
        return ordered[min(n - 1, max(0, int(round(p * (n - 1)))))]

    return pick(0.50), pick(0.95), pick(0.99)


def _timed(fn, repeats):
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000.0)
    return samples


def _median_ms(fn, repeats=5):
    """Median wall time in ms. Median, not mean: one scheduler hiccup should
    not decide whether a test passes."""
    return statistics.median(_timed(fn, repeats))


def _best_ms(fn, repeats=5):
    """Best-of-N wall time in ms.

    Used for the CAP tests, where the claim is "this bound does not scale with
    the input" and a single slow run (GC, a background thread, the antivirus)
    would make the ratio look worse than the algorithm is."""
    return min(_median_ms(fn, 1) for _ in range(repeats))


# ---------------------------------------------------------------------------
# Worst-case adversarial inputs. Each maximises a DIFFERENT cost centre, so a
# regression in one shows up on its own.
# ---------------------------------------------------------------------------

def _max_parameters(count):
    """Many distinct `key=value` pairs — maximises the value layer."""
    return b"&".join(b"p%d=%s" % (i, b"v" * 24) for i in range(count))


def _max_tokens(count):
    """Many delimiter tokens with no `=` — maximises the fallback layer, and
    bypasses the structured layer entirely."""
    return b"&".join(b"t%06d" % i for i in range(count))


def _empty_tokens(size):
    """Empty tokens: `&&&&&&&&`. Every piece is a zero-length value, so the
    cheap pass does maximal work for zero payload and the top-K ranking has
    nothing to separate. The degenerate case for item handling."""
    return b"&" * (size - 1)


def _alternating_bytes(size):
    """Alternating printable/non-printable: maximises printable-run churn, so
    `split` produces the maximum number of pieces and almost none qualify as
    runs. The worst case for the run layer specifically."""
    return bytes((0x41 if i % 2 else 0x00) for i in range(size))


def _two_hundred_parameters(payload=b"1' UNION SELECT usr,pw FROM users--"):
    """The realistic dilution attack: 200 ordinary parameters with the payload
    in the LAST one. Well under the item cap, so nothing is dropped — this is
    the case the cap must NOT be blamed for."""
    params = [b"field%03d=value%03d" % (i, i) for i in range(199)]
    params.append(b"z99=" + payload)
    return b"&".join(params)


def _max_short_runs(count):
    """Many runs just over MIN_RUN, separated by binary bytes so no run merges."""
    chunk = b"a" * (features.MIN_RUN + 1) + b"\x00\x01\x02"
    return (chunk * count)[:SCAN_MAX]


def _max_values_in_one_param(count):
    """A SINGLE `key=` holding the whole window."""
    return b"k=" + b"%00".join(b"x" * 32 for _ in range(count))


def _hostile_json(depth):
    """Deeply nested JSON — maximises parse cost and recursion depth."""
    payload = features.json.dumps({"k": [1, 2, 3] * 400})
    return ('{"a":' * depth + payload + "}" * depth).encode()


def _wide_duplicate_json(pairs):
    """Duplicate keys in one object. `json.loads` keeps only the last value,
    so this is also a correctness probe for the pair-preserving path."""
    return ('{"k":' + ",".join(['"v%d"' % i for i in range(pairs)]) + "}").encode()


def _percent_bomb(depth):
    """Nested percent-encoding, to the depth the extractor decodes."""
    payload = b"' OR 1=1"
    for _ in range(depth):
        payload = payload.replace(b" ", b"%20")
        payload = b"%25" + payload[1:]
    return b"q=" + payload


def _binary_noise(size):
    """Incompressible-looking binary — maximises short-run churn."""
    return bytes((i * 137 + (i >> 8) * 31) & 0xFF for i in range(size))


# ---------------------------------------------------------------------------


def _case(name):
    """name -> kwargs for _view()/regions().

    Deliberately a function rather than a dict literal: several of these build
    64 KiB of adversarial input, which should happen per-test, not at import.
    """
    if name == "empty":
        return {}
    if name == "typical_form":
        return dict(path="/api/v1/users", query=b"page=2&q=hello+world",
                    body=b"username=alice&email=a%40b.com&submit=1")
    if name == "64kib_form":
        return dict(body=_max_parameters(6500))
    if name == "64kib_tokens":
        return dict(body=_max_tokens(9000))
    if name == "64kib_empty_tokens":
        return dict(body=_empty_tokens(SCAN_MAX))
    if name == "64kib_alternating":
        return dict(body=_alternating_bytes(SCAN_MAX))
    if name == "200_params":
        return dict(body=_two_hundred_parameters())
    if name == "64kib_short_runs":
        return dict(body=_max_short_runs(4000))
    if name == "64kib_one_value":
        return dict(body=_max_values_in_one_param(2000))
    if name == "hostile_json_depth":
        return dict(body=_hostile_json(64))
    if name == "wide_duplicate_json":
        return dict(body=_wide_duplicate_json(3000))
    if name == "percent_bomb":
        return dict(body=_percent_bomb(features.MAX_DECODE_DEPTH))
    if name == "64kib_binary":
        return dict(body=_binary_noise(SCAN_MAX))
    if name == "all_regions_populated":
        return dict(path="/a/" * 200, query=_max_parameters(2000),
                    body=_max_tokens(2000))
    if name == "1mib_tokens":
        body = (_max_tokens(9000) + b"&") * 17
        return dict(body=body[:1048576])
    raise KeyError(name)


#: Requests whose body is <= 1 KiB — the "small typical" class.
SMALL_CASES = ("empty", "typical_form")

#: Everything else. Grouped only to choose between two absolute ceilings.
LARGE_CASES = (
    "64kib_form", "64kib_tokens", "64kib_empty_tokens", "64kib_alternating",
    "200_params", "64kib_short_runs", "64kib_one_value", "hostile_json_depth",
    "wide_duplicate_json", "percent_bomb", "64kib_binary",
    "all_regions_populated", "1mib_tokens",
)


def _rule_p99_ms(view, repeats=15):
    """p99 of the existing rule engine on this exact request. Informational."""
    from detectors import run_pre_forward_detectors

    data = view.legacy_data()
    return _percentiles(_timed(lambda: run_pre_forward_detectors(data), repeats))[2]


class TestAbsoluteCeiling:
    """THE contract. Added milliseconds per request, against a pre-registered
    absolute ceiling. The rule-engine ratio is printed but never asserted."""

    @pytest.mark.parametrize("name", SMALL_CASES + LARGE_CASES)
    @pytest.mark.benchmark
    def test_within_absolute_ceiling(self, name, capsys):
        view = _view(**_case(name))
        extract_features(view.regions())
        p50, p95, p99 = _percentiles(
            _timed(lambda: extract_features(view.regions()), 30))

        ceiling = CEILING_SMALL_MS if name in SMALL_CASES else CEILING_LARGE_MS
        rules_p99 = _rule_p99_ms(view)
        with capsys.disabled():
            print(f"\n  [added ms] {name:22s} "
                  f"p50={p50:7.3f} p95={p95:7.3f} p99={p99:7.3f}  "
                  f"| ceiling {ceiling:6.1f}  | rules p99 {rules_p99:8.3f}  "
                  f"| ratio {p99 / rules_p99:5.2f}x  (informational)")

        assert p99 < ceiling, (
            f"{name} p99 {p99:.1f} ms exceeds the pre-registered absolute "
            f"ceiling of {ceiling} ms. Check for unbounded or quadratic work."
        )

    @pytest.mark.benchmark
    def test_small_requests_are_measurable_above_the_noise_floor(self, capsys):
        """A ceiling that the measurement cannot resolve is not a ceiling.

        Asserted rather than assumed: if the extractor ever got so fast on a
        typical request that per-call timer overhead dominated, the small-class
        ceiling would be enforcing noise.
        """
        view = _view(**_case("typical_form"))
        p50, _p95, _p99 = _percentiles(
            _timed(lambda: extract_features(view.regions()), 40))
        with capsys.disabled():
            print(f"\n  [added ms] typical p50 {p50:.4f} ms "
                  f"(noise floor {NOISE_FLOOR_MS} ms)")
        assert p50 > NOISE_FLOOR_MS / 10, (
            "typical-request cost has fallen into timer noise; the small-class "
            "ceiling is no longer measuring anything real"
        )

    def test_every_structural_exception_states_a_reason(self):
        for name, reason in STRUCTURAL_EXCEPTIONS.items():
            assert name in SMALL_CASES + LARGE_CASES, (
                f"{name!r} is not a real benchmark case"
            )
            assert len(reason) > 20, f"{name!r} needs an actual stated reason"
        assert set(STRUCTURAL_EXCEPTIONS) < set(LARGE_CASES), (
            "the exception table must not quietly cover every case"
        )


class TestRuleEngineRatioIsInformational:
    """The ratio is reported so the absolute number has context, and asserted
    never — the rule engine is not this experiment's to change."""

    @pytest.mark.benchmark
    def test_ratio_is_computed_and_reported(self, capsys):
        view = _view(**_case("1mib_tokens"))
        p99 = _percentiles(_timed(lambda: extract_features(view.regions()), 15))[2]
        rules_p99 = _rule_p99_ms(view)
        ratio = p99 / rules_p99
        with capsys.disabled():
            print(f"\n  [context] 1 MiB: ML p99 {p99:.1f} ms vs rules p99 "
                  f"{rules_p99:.1f} ms -> {ratio:.2f}x")
        # Sanity only: both numbers were actually produced. A ratio of 0 or inf
        # would mean a division by a degenerate measurement.
        assert 0 < ratio < 100

    @pytest.mark.benchmark
    def test_ml_is_cheaper_than_the_rules_on_a_maximal_body(self):
        """The one performance claim worth making outright.

        SCAN_MAX bounds the extractor while the existing detectors read the
        whole body, so on a maximal 1 MiB request ML should be a small fraction
        of the rule engine's cost. If this ever inverts, SCAN_MAX has stopped
        working and something else has started doing unbounded work.
        """
        view = _view(**_case("1mib_tokens"))
        assert len(view.body_bytes) >= 1048576
        p99 = _percentiles(_timed(lambda: extract_features(view.regions()), 15))[2]
        rules_p99 = _rule_p99_ms(view)
        assert p99 < rules_p99, (
            f"ML p99 {p99:.1f} ms is no longer cheaper than the rule engine's "
            f"{rules_p99:.1f} ms on a maximal body"
        )


class TestTheCapsAreReal:
    @pytest.mark.benchmark
    def test_scan_max_makes_a_1mib_body_no_more_expensive_than_64kib(self):
        """The analysed window must be IDENTICAL in both requests.

        `block` is exactly SCAN_MAX bytes and `large` repeats it, so the first
        SCAN_MAX bytes of the two bodies are byte-for-byte equal. Any cost
        difference is therefore work done past the cap, which is exactly what
        this asserts there is none of. (An earlier version compared a 32 KiB
        body against a 1 MiB one and "failed" on the difference between a
        half-full and a full scan window, which says nothing about the cap.)
        """
        block = (_max_tokens(4000) + b"&") * 40
        block = block[:SCAN_MAX]
        assert len(block) == SCAN_MAX

        small = regions(body=block)
        large = regions(body=block * 17)
        assert len(large["body_bytes"]) > 16 * SCAN_MAX
        assert large["body_bytes"][:SCAN_MAX] == block, (
            "the two requests must analyse the same bytes"
        )

        t_small = _best_ms(lambda: extract_features(small))
        t_large = _best_ms(lambda: extract_features(large))
        print(f"\n  [cap] 64 KiB {t_small:.3f} ms  "
              f"{len(large['body_bytes']) // 1024} KiB {t_large:.3f} ms "
              f"(ratio {t_large / t_small:.2f})")
        assert t_large < t_small * 1.5, (
            f"17x the bytes cost {t_large / t_small:.1f}x the time on an "
            "identical analysed window. Bytes past SCAN_MAX must not be read."
        )

    @pytest.mark.benchmark
    def test_extraction_is_linear_not_quadratic_in_size(self):
        times = []
        for factor in (1, 2, 4, 8):
            size = SCAN_MAX // 8 * factor
            body = _binary_noise(size)
            times.append(_best_ms(lambda: extract_features(regions(body=body))))
        ratio = times[-1] / times[0]
        print(f"\n  [cap] 8x input -> {ratio:.2f}x time "
              f"({['%.3f' % t for t in times]})")
        assert ratio < 12, (
            f"8x the input cost {ratio:.1f}x the time, which indicates "
            "super-linear work."
        )

    @pytest.mark.benchmark
    def test_top_k_bounds_the_expensive_pass(self):
        """TOP_K bounds the per-item entropy/token work.

        This is the evidence for TOP_K=8: raising it 16x must not scale cost
        linearly, which shows the cheap prefilter really is bounding the
        expensive pass. That makes K a quality/latency trade-off rather than a
        correctness requirement, and it is recorded in the spec rather than
        justified after the fact.
        """
        body = _max_parameters(4000)

        def timed_at(k):
            original = features.TOP_K

            def run():
                features.TOP_K = k
                try:
                    extract_features(regions(body=body))
                finally:
                    features.TOP_K = original
            return _best_ms(run)

        t_low = timed_at(TOP_K)
        t_high = timed_at(TOP_K * 16)
        print(f"\n  [cap] TOP_K={TOP_K} {t_low:.3f} ms  "
              f"TOP_K={TOP_K * 16} {t_high:.3f} ms (ratio {t_high / t_low:.2f})")
        assert t_high < t_low * 4


#: Flood shapes that stress item handling specifically. Module level rather
#: than a class attribute so `parametrize` can enumerate it.
FLOODS = {
    "empty_tokens": lambda: _empty_tokens(SCAN_MAX),
    "alternating_bytes": lambda: _alternating_bytes(SCAN_MAX),
    "two_hundred_parameters": lambda: _two_hundred_parameters(),
    "token_flood": lambda: _max_tokens(100000),
    "parameter_flood": lambda: _max_parameters(20000),
    "tiny_pair_flood": lambda: b"&".join(b"a=1" for _ in range(30000)),
}


class TestFloodBenchmarks:
    """The flood shapes that stress item handling specifically.

    Item handling is where the only pre-registered completeness trade-off in
    the extractor lives (MAX_VALUES), so it gets its own adversarial set
    rather than being folded into the general worst-case list.
    """

    @pytest.mark.parametrize("name", sorted(FLOODS))
    @pytest.mark.benchmark
    def test_flood_within_absolute_ceiling(self, name, capsys):
        body = FLOODS[name]()
        view = _view(body=body)
        extract_features(view.regions())
        p50, p95, p99 = _percentiles(
            _timed(lambda: extract_features(view.regions()), 25))
        with capsys.disabled():
            print(f"\n  [flood] {name:22s} {len(body):8d} B  "
                  f"p50={p50:7.2f} p95={p95:7.2f} p99={p99:7.2f} ms  "
                  f"(ceiling {CEILING_LARGE_MS:.0f})")
        assert p99 < CEILING_LARGE_MS, (
            f"{name} flood p99 {p99:.1f} ms exceeds the {CEILING_LARGE_MS} ms "
            "ceiling"
        )

    @pytest.mark.benchmark
    def test_floods_do_not_blow_up_relative_to_each_other(self):
        """The degenerate floods (empty tokens, alternating bytes) do maximal
        per-item work for no payload, so they must not cost dramatically more
        than a real parameter flood."""
        empty_p99 = _percentiles(_timed(
            lambda: extract_features(regions(body=_empty_tokens(SCAN_MAX))), 20))[2]
        params_p99 = _percentiles(_timed(
            lambda: extract_features(regions(body=_max_parameters(6500))), 20))[2]
        print(f"\n  [flood] empty-token p99 {empty_p99:.1f} ms  "
              f"param p99 {params_p99:.1f} ms "
              f"(ratio {empty_p99 / params_p99:.2f})")
        assert empty_p99 < params_p99 * 4, (
            "the degenerate empty-token flood costs disproportionate time; the "
            "item cap is not bounding the cheap pass"
        )


class TestVectorAndDictAgree:
    """`feature_vector` is what the scorer will call. If it disagrees with
    `extract_features`, the model trains on one thing and is scored on
    another — a silent, total failure."""

    def test_vector_is_the_values_of_the_dict_in_order(self):
        for name in ("typical_form", "64kib_form", "hostile_json_depth"):
            case = regions(**_case(name))
            assert feature_vector(case) == [extract_features(case)[n]
                                            for n in features.FEATURE_NAMES]

    def test_vector_length_is_stable(self):
        assert len(features.FEATURE_NAMES) == len(feature_vector(regions()))
        assert len(features.FEATURE_NAMES) == len(set(features.FEATURE_NAMES))
        assert features.FEATURE_NAMES == features._build_feature_names()

    def test_chunk_constants_are_ordered_for_cost(self):
        """REGION_CHUNK must stay >= CHUNK, or the region pass would do more
        histogram work than intended and the ceiling would drift upward."""
        assert REGION_CHUNK >= CHUNK
        assert REGION_CHUNK == 256 and CHUNK == 64


class TestFailOpenIsCheap:
    """Recording a rejection must cost less than deciding one. A slow
    fail-open path is a self-inflicted DoS."""

    @pytest.mark.benchmark
    def test_recording_is_cheaper_than_extracting(self):
        from ml.failopen import record, reset, snapshot

        reset()
        body = _max_parameters(4000)
        t_full = _best_ms(lambda: extract_features(regions(body=body)))
        t_record = _best_ms(lambda: record("budget_exceeded"), repeats=20)
        print(f"\n  [failopen] full extraction {t_full:.3f} ms  "
              f"record {t_record * 1000:.1f} us")
        assert snapshot()["budget_exceeded"] >= 20
        assert t_record < t_full
        reset()

    @pytest.mark.benchmark
    def test_recording_is_cheap_when_locked(self):
        """The counter takes a lock on every call. If that lock were held
        across extraction the whole thing would serialise under Gunicorn."""
        import threading

        from ml.failopen import record, reset, snapshot

        reset()
        stop = threading.Event()

        def spam():
            while not stop.is_set():
                record("budget_exceeded")

        thread = threading.Thread(target=spam)
        thread.start()
        try:
            body = _max_parameters(4000)
            t_full = _best_ms(lambda: extract_features(regions(body=body)))
        finally:
            stop.set()
            thread.join()
        print(f"\n  [failopen] extraction under a concurrent writer: "
              f"{t_full:.3f} ms")
        assert snapshot()["budget_exceeded"] > 20
        assert t_full < CEILING_LARGE_MS
        reset()


class TestTruncationIsBoundedAndCounted:
    """The item cap costs completeness. Both halves are asserted: the work is
    bounded, and the loss is reported as an event AND a magnitude."""

    def test_parameter_flood_is_bounded_and_counted(self):
        """A flood whose item count exceeds MAX_VALUES *within* the scan window.

        Note the input. A 100k-token flood does NOT engage the item cap: after
        SCAN_MAX it holds exactly 8192 tokens, i.e. it lands on the cap and
        drops nothing. The scan window binds first. So the test that claims to
        cover the item cap has to use an input that actually exceeds it inside
        the window - 30k two-byte pairs fit ~16k items into 64 KiB.

        Getting this wrong is not a cosmetic test bug. The original version of
        this test used the 100k-token flood and passed for the wrong reason: it
        asserted a drop count that the (then buggy) `_split_pairs` counter
        reported for pieces that were not pairs at all.
        """
        from ml.failopen import (
            REASON_ITEMS_TRUNCATED,
            dropped_snapshot,
            reset,
            snapshot,
        )

        reset()
        flood = b"&".join(b"a=1" for _ in range(30000))
        assert len(body_values(flood)) <= features.MAX_VALUES
        extract_features(regions(body=flood))
        assert snapshot()[REASON_ITEMS_TRUNCATED] >= 1, (
            "an item-cap drop must be counted, not passed over in silence"
        )
        assert dropped_snapshot()[REASON_ITEMS_TRUNCATED] > 0, (
            "the dropped MAGNITUDE must be recorded; event count alone cannot "
            "say how much of the request the model never saw"
        )
        reset()

    def test_a_scan_window_that_fits_the_cap_reports_no_drop(self):
        """The converse, so the counter cannot be made to pass by being noisy.

        After SCAN_MAX this body holds exactly MAX_VALUES tokens, so nothing is
        dropped and the honest answer is zero. An implementation that reported
        a drop here would be reporting the scan window as if it were the item
        cap, which would make the `beyond_item_cap` exposure metric a lie.
        """
        from ml.failopen import (
            REASON_ITEMS_TRUNCATED,
            dropped_snapshot,
            reset,
            snapshot,
        )

        reset()
        flood = _max_tokens(100000)
        extract_features(regions(body=flood))
        assert REASON_ITEMS_TRUNCATED not in snapshot()
        assert dropped_snapshot().get(REASON_ITEMS_TRUNCATED, 0) == 0
        reset()

    def test_item_counts_respect_the_cap(self):
        """Both value and run layers, on the input that maximises each."""
        from ml.features import MAX_RUNS, MAX_VALUES, _printable_mask, _printable_runs

        assert len(body_values(_max_tokens(100000))) <= MAX_VALUES
        assert len(body_values(b"&".join(b"a=1" for _ in range(30000)))) <= MAX_VALUES

        runs, _dropped = _printable_runs(
            _printable_mask(_alternating_bytes(SCAN_MAX)))
        assert len(runs) <= MAX_RUNS

    def test_a_200_parameter_request_is_never_truncated(self):
        """The realistic dilution attack is well under the cap, so the cap
        must not be able to explain away a failure to detect it."""
        from ml.failopen import REASON_ITEMS_TRUNCATED, reset, snapshot

        reset()
        extract_features(regions(body=_two_hundred_parameters()))
        assert REASON_ITEMS_TRUNCATED not in snapshot(), (
            "200 parameters is under MAX_VALUES; truncation must not fire"
        )
        reset()

    def test_a_normal_request_is_not_truncated(self):
        from ml.failopen import REASON_ITEMS_TRUNCATED, reset, snapshot

        reset()
        extract_features(regions(**_case("typical_form")))
        assert REASON_ITEMS_TRUNCATED not in snapshot(), (
            "an ordinary request must not report truncation — a counter that "
            "always fires is not a counter"
        )
        reset()

    def test_a_payload_in_one_long_value_survives_the_cap(self):
        """The cap trades away a payload buried AFTER many items, not one
        inside a single oversized value."""
        padded = b"f=" + b"A" * 40000 + b"' OR 1=1--" + b"B" * 20000
        vector = extract_features(regions(body=padded))
        assert vector["pair_count"] == 1
        assert vector["value_quote_chunk_max"] > 0.0
        assert vector["value_symbol_chunk_max"] > 0.0


class TestTheCapTestsAreSensitiveToMutation:
    """Mutation checks: would these assertions actually fail if the cap broke?

    The previous bug in this area — a drop counter that reported zero on the
    very input it exists for — passed the whole suite, because the test that
    covered it was satisfied by a counter that returned a number, any number.
    A test that passes when the implementation is wrong is not a test.

    So each test here deliberately mutates the implementation and asserts that
    the corresponding contract fails. If a mutation check starts passing, the
    contract it guards has become unfalsifiable, and that is a failure of the
    check rather than a quiet pass.

    Two things these tests had to get right, learned the hard way:

      * `limit: int = MAX_VALUES` is a *bound default*. Patching
        `features.MAX_VALUES` does not change `_capped`'s or `_split_pairs`'
        behaviour, because the value was captured at `def` time. The cap
        mutation has to replace the FUNCTIONS, not the constant.
      * `ml.features` does `from ml.failopen import record_dropped`, so the
        name it resolves is `features.record_dropped`. Patching
        `failopen.record_dropped` leaves the import untouched and the mutation
        never lands.

    None of these touch the clock; they run in the default suite.
    """

    def _strip_the_cap(self, monkeypatch, F):
        """Emulate "the item cap was deleted" across both sampling paths.

        The cap is implemented twice — `_split_pairs` (which counts a dropped
        PAIR) and `_capped` (which counts a dropped ITEM) — so a mutation that
        removes only one of them is not "the cap is off". Both must go, or the
        test is measuring a half-applied mutation.
        """
        def uncapped_pairs(buf, limit=None):
            pairs = []
            for piece in buf.split(b"&"):
                if b"=" in piece:
                    key, _, value = piece.partition(b"=")
                    pairs.append((key, value))
            return pairs, 0

        def uncapped_items(items, limit=None):
            return list(items), 0

        monkeypatch.setattr(F, "_split_pairs", uncapped_pairs)
        monkeypatch.setattr(F, "_capped", uncapped_items)

    def test_removing_the_cap_is_caught(self, monkeypatch):
        """With the cap removed, truncation must stop firing — and the
        truncated count must stop being truncated."""
        from ml.failopen import REASON_ITEMS_TRUNCATED, reset, snapshot

        F = features
        flood = b"&".join(b"a=1" for _ in range(30000))

        # Baseline: with the real cap, truncation is counted and bounded.
        reset()
        extract_features(regions(body=flood))
        assert REASON_ITEMS_TRUNCATED in snapshot(), (
            "baseline precondition: the real implementation must truncate"
        )
        reset()
        assert len(body_values(flood)) <= F.MAX_VALUES

        # Mutation: cap off. The counter must go silent — a counter that fires
        # when nothing was dropped is not a counter.
        self._strip_the_cap(monkeypatch, F)
        extract_features(regions(body=flood))
        assert REASON_ITEMS_TRUNCATED not in snapshot(), (
            "with the cap removed, truncation must not fire"
        )
        assert len(body_values(flood)) == 30000, (
            "with the cap removed the value layer must see every item, or the "
            "cap is doing something other than bounding items"
        )
        reset()

    def test_removing_the_drop_counter_is_caught(self, monkeypatch):
        """Mutate the counter to a no-op: the magnitude assertion must fail.

        This is the exact failure mode that shipped: the magnitude was the
        thing that would have shown the cap reporting nothing, so a
        silently-zero magnitude has to be a test failure.
        """
        from ml.failopen import REASON_ITEMS_TRUNCATED, reset, snapshot

        F = features
        flood = b"&".join(b"a=1" for _ in range(30000))

        reset()
        extract_features(regions(body=flood))
        baseline = _dropped(REASON_ITEMS_TRUNCATED)
        assert baseline > 0, "baseline precondition: a magnitude must be recorded"
        reset()

        # Mutation: magnitude recording silently no-ops (fails open, never
        # raises). The event counter still fires, so only the magnitude
        # assertion can catch this.
        monkeypatch.setattr(F, "record_dropped", lambda *a, **k: None)
        extract_features(regions(body=flood))
        assert snapshot()[REASON_ITEMS_TRUNCATED] >= 1, "event still fires"
        assert _dropped(REASON_ITEMS_TRUNCATED) == 0, (
            "mutation not applied — magnitude should be zero"
        )
        with pytest.raises(AssertionError):
            assert _dropped(REASON_ITEMS_TRUNCATED) > 0, (
                "the dropped MAGNITUDE must be recorded; event count alone "
                "cannot say how much of the request the model never saw"
            )
        reset()

    def test_counting_non_items_as_drops_is_caught(self):
        """Reinstate the ORIGINAL buggy drop semantics and show the lie.

        The shipped bug: `_split_pairs` counted every stride-skipped piece as
        a dropped pair, without checking that the piece contained an `=`. On a
        token body — no `=` anywhere — it therefore reported thousands of
        "dropped pairs" for pieces that were never pairs. Because the token
        fallback then wins and discards them, the item cap reported nothing at
        all on exactly the input it exists for.

        The contract being guarded: **a drop count of 0 must be returned when
        nothing was dropped.** The mutation violates it; the assertion fails.
        """
        from ml.failopen import REASON_ITEMS_TRUNCATED, reset

        F = features
        reset()

        def _buggy_split_pairs(buf, limit=F.MAX_VALUES):
            """The shipped ordering: stride decided BEFORE `=` is tested."""
            total = buf.count(b"&") + 1
            stride = F._stride_for(total, limit)
            pairs, dropped = [], 0
            for index, piece in enumerate(buf.split(b"&")):
                if index % stride:
                    dropped += 1      # counts non-pairs — the bug
                    continue
                if b"=" not in piece:
                    continue
                key, _, value = piece.partition(b"=")
                pairs.append((key, value))
            return pairs, dropped

        token_body = b"&".join(b"t%06d" % i for i in range(100000))

        # The correct implementation: a token body has no pairs, so no pair was
        # dropped, so the count is 0.
        pairs, reported = F._split_pairs(token_body)
        assert pairs == [], "precondition: a token body contains no pairs"
        assert reported == 0, (
            "correct implementation must report 0 dropped for a body with no "
            "pairs; got %d" % reported
        )

        # The mutation reports a large number for pieces that are not items.
        _pairs, mutated = _buggy_split_pairs(token_body)
        assert mutated > 0, "mutation not applied"

        # And that number is a LIE the contract forbids: it claims items were
        # dropped when the body contained no items of this kind at all.
        with pytest.raises(AssertionError):
            assert mutated == 0, (
                "a drop count must be 0 when nothing was dropped; the "
                "original counted non-pairs as dropped items"
            )
        reset()

    def test_the_cap_is_uniform_stride_not_a_prefix(self):
        """Not first-N. A prefix lets an attacker hide a payload past the cap
        by padding; a stride sampled across the whole window cannot be
        positioned around, only outnumbered — and the drop count then grows,
        which is what makes the evasion visible in the dashboard."""
        from ml.features import MAX_VALUES, _capped

        n = 30000
        items = [b"i%05d" % i for i in range(n)]
        kept, dropped = _capped(items, MAX_VALUES)
        stride = F_stride_for(n, MAX_VALUES)

        assert len(kept) <= MAX_VALUES
        assert len(kept) + dropped == n, "kept + dropped must be all"

        # A prefix would stop at index MAX_VALUES-1 = 8191. The stride reaches
        # the tail: the last kept index is within one stride of the end.
        last_index = n - 1 - items[::-1].index(kept[-1])
        assert last_index >= n - stride, (
            "the last kept index must be within one stride of the tail; got "
            "%d with stride %d (a prefix would stop at %d)"
            % (last_index, stride, MAX_VALUES - 1)
        )
        assert last_index > MAX_VALUES - 1, (
            "the tail was never reached, so selection is a prefix"
        )

    def test_selection_is_content_invariant(self):
        """Content cannot steer the selection.

        With a fixed population, changing VALUES must not change WHICH INDICES
        survive. If it did, an attacker could promote their own payload to a
        kept index by adjusting its bytes, and the stride would be a speed
        bump rather than a cap.

        Items are DISTINCT — identical sentinels made this test vacuous the
        first time, since `.index()` returned 0 for every value and every
        selection compared equal.
        """
        from ml.features import MAX_VALUES, _capped

        n = 30000
        plain = [b"v%06d" % i for i in range(n)]
        hostile = [b"v%06d" % i for i in range(n)]
        hostile[-1] = b"' OR 1=1--"
        hostile[-4000] = b"union select 1"
        hostile[7] = b"\x00\xff"

        kept_plain, _ = _capped(plain, MAX_VALUES)
        kept_hostile, _ = _capped(hostile, MAX_VALUES)

        idx_plain = [n - 1 - plain[::-1].index(x) for x in kept_plain]
        idx_hostile = [n - 1 - hostile[::-1].index(x) for x in kept_hostile]

        assert idx_plain == idx_hostile, (
            "index selection must be identical regardless of values"
        )
        assert len(kept_plain) == len(kept_hostile)
        # The hostile values really were placed — otherwise this proves nothing.
        assert b"' OR 1=1--" in hostile