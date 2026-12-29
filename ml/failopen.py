"""
ml/failopen.py — the counter behind every silent skip in the ML path.

The ML detector is advisory. It never blocks, and it must never be the
reason a request fails. So every place the ML path can decline to produce a
score records why, here, rather than swallowing the reason.

Why a counter and not just a log line:

  * A log line is per-event and gets lost in proxy noise; a counter is the
    only way to notice that ML has been silently dead for a week because an
    artifact failed to load on startup.
  * Shadow mode (Tier 1) is expected to produce *no* blocking behaviour at
    all, so "nothing happened" is the normal case. The only honest evidence
    that ML is actually running is a fail-open count that stays flat while
    the scored-request count rises. Both numbers belong on the dashboard.

This is a diagnostic counter, not a security control. It holds counts in
process memory: under Gunicorn with multiple workers each process keeps its
own tally, so the dashboard must read it per worker or accept that it is a
per-process figure. That limitation is deliberate and documented rather than
papered over with a store that would need its own failure mode.
"""

import threading
from collections import Counter

_LOCK = threading.Lock()
_REASONS = Counter()
_DROPPED = Counter()

#: The reason strings used across the ML path. Declared here so a typo in a
#: call site is a test failure rather than a silently new bucket.
REASON_DISABLED = "disabled_by_config"
REASON_NO_ARTIFACT = "artifact_missing"
REASON_BAD_ARTIFACT = "artifact_invalid"
REASON_FEATURE_MISMATCH = "feature_contract_mismatch"
REASON_BAD_INPUT = "bad_input"
REASON_EXCEPTION = "unexpected_exception"
REASON_LATENCY = "latency_budget_exceeded"
#: The extractor hit an item cap and analysed a prefix of the value/run layers
#: instead of the whole region. NOT a scoring skip — a score is still produced
#: — but it is a partial view, so it is counted rather than passed over. A
#: payload placed after the cap in a parameter flood is invisible to the value
#: layer, which is a pre-registered evasion with a measurable cost to the
#: attacker (they must pad to the cap on every request).
REASON_ITEMS_TRUNCATED = "items_truncated"

ALL_REASONS = (
    REASON_DISABLED,
    REASON_NO_ARTIFACT,
    REASON_BAD_ARTIFACT,
    REASON_FEATURE_MISMATCH,
    REASON_BAD_INPUT,
    REASON_EXCEPTION,
    REASON_LATENCY,
    REASON_ITEMS_TRUNCATED,
)


def record(reason: str) -> None:
    """Note that the ML path declined to score a request, and why.

    Never raises: this is called from inside the failure path, so an
    exception here would convert a recoverable skip into a request failure.
    """
    try:
        with _LOCK:
            _REASONS[reason] += 1
    except Exception:
        pass


def record_dropped(reason: str, amount: int) -> None:
    """Note how MANY items a partial view of the request left out.

    `record` counts events; this counts magnitude, because "1% of requests hit
    the item cap" and "1% of items within those requests were skipped" are very
    different exposure, and only the second one says how much of the request the
    model did not see. Both are read off the dashboard.

    Never raises, for the same reason `record` does not: this runs on the
    extraction path, and turning a diagnostic into an exception would fail the
    request.
    """
    if amount <= 0:
        return
    try:
        with _LOCK:
            _DROPPED[reason] += amount
    except Exception:
        pass


def dropped_snapshot() -> dict:
    """A copy of the per-reason dropped-item totals."""
    with _LOCK:
        return dict(_DROPPED)


def dropped_total() -> int:
    """Total items skipped across all reasons."""
    with _LOCK:
        return sum(_DROPPED.values())


def snapshot() -> dict:
    """A copy of the current per-reason counts. Safe to read at any time."""
    with _LOCK:
        return dict(_REASONS)


def total() -> int:
    """Total skips across all reasons."""
    with _LOCK:
        return sum(_REASONS.values())


def reset() -> None:
    """Zero the counters. For tests and for the benchmark harness."""
    with _LOCK:
        _REASONS.clear()
        _DROPPED.clear()
