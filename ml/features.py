"""
ml/features.py — Phase 1: HTTP request → fixed numerical feature vector.

WHAT THIS MODULE READS
----------------------
Exactly three things: the bytes of the request path, the query string, and
the body. Nothing else.

    view.regions() -> {"path_text", "query_bytes", "body_bytes"}

It never reads headers, never reads the HTTP method, and never consults a
declared content type. Those are all *client-declared* — an attacker can set
`Content-Type: application/octet-stream` on a request whose body is a text
payload and switch the features off. A feature switch the sender controls is
a switch the sender will flip, so the design rule enforced throughout is:

    A feature may be AUGMENTED by measured structure, never GATED by
    declared structure.

Concretely that means no feature is ever set to a sentinel, no code path
branches on Content-Type, and multipart parsing does not exist here (its
boundaries are declared in a header). A multipart body is handled as what it
measurably is: an opaque body containing text runs.

THE THREE VALUE LAYERS
-----------------------
Every region is decomposed three ways, and each is ALWAYS defined, so
breaking one cannot blind the extractor:

  1. STRUCTURED VALUES  — JSON string leaves, or `key=value` pairs. Duplicate
     keys are kept as separate pairs, so `?id=1&id=2` is two values, not one.
  2. DELIMITER TOKENS   — the fallback when structured parsing fails. The body
     is split on `& = " ' , ; \n \t`. An attacker who sends malformed JSON gets
     tokens, not zeros.
  3. PRINTABLE RUNS     — maximal spans of printable/whitespace bytes, for
     opaque bodies that have no parseable structure at all.

Layers 2 and 3 are what stop a payload from being diluted: a payload
surrounded by 200 junk parameters still wins the `max`/`min` aggregates,
because the aggregates are over per-item measurements rather than over one
concatenated string.

ANTI-DILUTION INSIDE A VALUE
----------------------------
A single value can itself be padded — 8 KiB of junk with the payload in the
middle. So full-featured items are additionally split into fixed CHUNK-byte
pieces and the chunk-level maxima are what get reported. Combined with the
region scan cap this means neither end-padding nor dilution hides a payload.

COST
----
Everything hot is a C-level `bytes` operation: `translate`, `count`, `split`,
`Counter`. The expensive per-item work (entropy, token stats) runs only on the
top-K candidates selected by a cheap prefilter, and the region is scanned only
up to SCAN_MAX bytes. TOP_K is set from measurement — see
tests/test_ml_latency.py for the worst-case benchmarks, including maximum runs,
maximum tokens, maximum parameters and hostile JSON.

The `re` module is deliberately not imported anywhere in the `ml` package: a
`re.search` with a literal would defeat the no-leakage scan that looks for
`re.compile`, and the run/token splitting here is faster in C anyway.
"""

import json
from collections import Counter
from math import log2
from urllib.parse import unquote_plus

from ml.failopen import (
    REASON_ITEMS_TRUNCATED,
    record,
    record_dropped,
)

# ---------------------------------------------------------------------------
# Constants. All are recorded in the model artifact's metadata so a trained
# model can never be served against a differently-parameterised extractor.
# ---------------------------------------------------------------------------

#: Bytes analysed per region. Bytes beyond this are NOT analysed. With the
#: default MAX_CONTENT_LENGTH of 1 MiB this means a payload in the last ~94% of
#: a maximal body is invisible to ML — a real, reported limitation, tracked as
#: its own evaluation bucket rather than hidden.
SCAN_MAX = 65536

#: Shortest span of printable bytes treated as a "run". Below this a run is
#: more likely to be binary noise than text.
MIN_RUN = 12

#: Fixed piece size for the intra-value and intra-run dilution maxima.
#:
#: Reduced from 256 to 64 after measurement. The chunk maxima are the
#: load-bearing anti-dilution defence, and they work on *density*, so making
#: them 4x finer is close to free: the pass is `translate` plus a handful of
#: `count` calls, all C, with no histogram and no Python-level loop.
#:
#: 256 was chosen before there was any measurement, and it was simply too
#: coarse — a payload straddling a boundary was diluted within each half.
CHUNK = 64

#: Fixed piece size for the REGION composition and entropy pass.
#:
#: Deliberately kept at 256, four times CHUNK. The region pass covers the whole
#: scanned window, so its chunk count is SCAN_MAX/size: at 64 that is 1024
#: chunks per region, and each one needs a 256-bin histogram plus a Python
#: entropy loop. That measured as the single hottest code in the extractor.
#: Region composition needs no finer resolution than the value layer does,
#: because a payload in a region is already caught by the chunk densities and
#: the run layer — the region pass exists to characterise the bulk.
REGION_CHUNK = 256

#: How many items per layer get full (expensive) features. The rest get only
#: the cheap byte-class pass. Set by measurement, not by guess.
TOP_K = 8

#: Hard item caps, and the rule for choosing WHICH items survive them.
#:
#: VALUE: 8192 per layer. Justified by measurement, not taste. A 64 KiB
#: form-encoded body holds roughly 6500 `k=v` pairs, so an ordinary
#: maximal-size request is analysed COMPLETELY and this cap never binds on it.
#: It binds only on deliberate floods, which is what a DoS backstop should
#: do. The cheap byte-class pass costs ~6 C calls per item; measured at 2.8 ms
#: for 2600 realistic values and 33 ms for the degenerate worst case of 32768
#: single-byte items, which is why the cap sits where it does.
#:
#: SELECTION RULE: uniform stride over the whole window, never a prefix.
#:
#:     stride = ceil(estimated_items / MAX_VALUES)
#:     examine item i if and only if i mod stride == 0
#:
#: Two properties this buys over the obvious alternatives, both of which are
#: steerable — meaning an attacker can reliably place a payload where it is
#: never analysed:
#:
#:   * NOT FIRST-N. Taking a prefix means any payload at index >= MAX_VALUES
#:     is invisible on EVERY request, deterministically. Padding 8192 junk
#:     parameters in front of the payload is a fixed, reusable trick. A
#:     stride sample analyses items spread across the entire window, so a
#:     payload at the end of a flood is examined on the same terms as one at
#:     the start.
#:
#:   * NON-STEERABLE BY CONTENT. Selection reads item INDEX only; it never
#:     inspects what an item contains. An attacker cannot promote or demote
#:     their payload by changing its bytes — only by changing its position,
#:     and every position is covered identically. A content-ranked selection
#:     (top-K by suspicion) would be steerable in the opposite direction:
#:     padding with items that look *more* suspicious than the payload.
#:
#: HONEST LIMITATION: the stride is computable by an attacker who knows this
#: file, so a determined adversary can compute the sampled indices and place a
#: single payload in a gap. Closing that would require sampling keyed by
#: something the attacker cannot predict, and any such key is either
#: content-derived (steerable) or random (unreproducible, which would make
#: train/serve parity untestable). Uniform stride is the best available
#: trade: it removes the deterministic prefix hiding spot, it makes the gap
#: structure uniform, and it makes padding to it expensive and conspicuous.
#:
#: Dropped items are counted (`failopen.record_dropped`), never discarded in
#: silence, and form the `beyond_item_cap` evaluation bucket in Gate 2.
MAX_VALUES = 8192
MAX_RUNS = 8192


def _stride_for(total: int, limit: int) -> int:
    """Sampling stride: 1 when the population fits, else ceil(total/limit).

    Ceiling rather than floor so the sample spans the whole population. A
    floor would overshoot the cap and under-cover the tail.
    """
    if total <= limit:
        return 1
    return -(-total // limit)

#: Percent-decoding passes. Mirrors the depth WebSentinel's own normalizer
#: uses, but implemented here independently — utils.normalize is off-limits
#: to this package (it also strips SQL comments, which is rule-side
#: preprocessing and would be a back door for signature knowledge).
MAX_DECODE_DEPTH = 3

#: Chunks per region that get the more expensive decode analysis, chosen by
#: `%` density. Bounds the Python-level decode work regardless of body size.
DECODE_CANDIDATE_CHUNKS = 2

#: JSON walking guards. Hostile input (deep nesting, huge node counts) must
#: fall back to delimiter tokens, never blow the stack or the clock.
MAX_JSON_DEPTH = 24
MAX_JSON_NODES = 4096

#: The WSGI server already percent-decoded PATH_INFO before the app saw it, so
#: the path carries one decode pass that the query string does not. Recorded
#: rather than silently absorbed, so path and query depths stay comparable.
PATH_PRE_DECODED_PASSES = 1

# ---------------------------------------------------------------------------
# Byte-class tables. One translate() call maps a whole buffer to class ids, so
# a single Counter over the result yields every composition ratio at once.
# ---------------------------------------------------------------------------


def _build_class_table(structural: bool) -> bytes:
    """Byte -> class id: 0 other/control, 1 digit, 2 upper, 3 lower,
    4 whitespace, 5 printable symbol, 6 structural delimiter.

    `structural=True` routes URL/form syntax characters into class 6, which
    is NOT reported as a symbol. That distinction matters: in a region, the
    `=` `&` `+` in `?q=a&page=2` are the request's grammar and appear in every
    benign parameterised request, so counting them as payload punctuation
    makes the region-level symbol ratio useless. Inside a *value* the same
    characters are payload — a `/` in `../../etc/passwd` is exactly what we
    are trying to see — so the value table keeps them in class 5.
    """
    ids = bytearray(256)
    syntax = b"=;&+?"
    for i in range(256):
        if 0x30 <= i <= 0x39:          # 0-9
            ids[i] = 1
        elif 0x41 <= i <= 0x5A:        # A-Z
            ids[i] = 2
        elif 0x61 <= i <= 0x7A:        # a-z
            ids[i] = 3
        elif i in (0x20, 0x09, 0x0A, 0x0D, 0x0B, 0x0C):  # whitespace
            ids[i] = 4
        elif 0x21 <= i <= 0x7E:
            ids[i] = 6 if (structural and i in syntax) else 5
        else:                          # control / non-ASCII
            ids[i] = 0
    return bytes(ids)


def _build_printable_table() -> bytes:
    """Maps printable ASCII and whitespace to themselves, everything else to
    a NUL separator. Whitespace is deliberately INCLUDED in the printable set:
    a multi-line payload is one run, not three fragments."""
    table = bytearray(256)
    for i in range(256):
        if 0x20 <= i <= 0x7E or i in (0x09, 0x0A, 0x0D):
            table[i] = i
        else:
            table[i] = 0x00
    return bytes(table)


def _build_delimiter_table(delimiters: bytes) -> bytes:
    table = bytearray(256)
    for i in range(256):
        table[i] = 0x00 if i in delimiters else i
    return bytes(table)


CLASS_TABLE_VALUE = _build_class_table(structural=False)
CLASS_TABLE_REGION = _build_class_table(structural=True)
PRINTABLE_TABLE = _build_printable_table()
# Query/form parameter delimiters.
PAIR_DELIMS = b"&=;"
# Fallback token delimiters, per the design note above.
TOKEN_DELIMS = b"&=;\"' ,\n\t"
TOKEN_TABLE = _build_delimiter_table(TOKEN_DELIMS)
QUOTE_BYTES = (b"'", b'"', b"`")

# Symbol-density bands for the all-values cheap pass. Band 0 is "looks like a
# normal word", band 3 is "almost entirely punctuation". A payload diluted
# among junk values shows up as a bump in the upper bands, which is why these
# are computed over ALL values rather than the top-K.
DENSITY_BANDS = (0.05, 0.2, 0.5)


# ---------------------------------------------------------------------------
# Primitive measurements. Everything here is C-level.
# ---------------------------------------------------------------------------


def _class_counts(buf: bytes, structural: bool = False) -> tuple:
    """(digit, upper, lower, whitespace, symbol) counts for the byte classes.

    `structural=True` uses the region table, which separates URL/form syntax
    characters from payload punctuation.

    Returns a plain 5-tuple rather than a Counter, and counts with `count` on
    the translated buffer rather than building a histogram object. Six C-level
    passes, zero Python-level iteration. This matters because the cheap pass
    runs over EVERY value in a request: a 4000-parameter body makes it 8000
    times, and the Counter version cost ~4x more in the constructor than the
    counting it saved. Measured, not assumed — see tests/test_ml_latency.py.
    """
    if not buf:
        return (0, 0, 0, 0, 0)
    mapped = buf.translate(CLASS_TABLE_REGION if structural else CLASS_TABLE_VALUE)
    return (
        mapped.count(1),
        mapped.count(2),
        mapped.count(3),
        mapped.count(4),
        mapped.count(5),
    )


def _printable_runs(translated: bytes, min_len: int = MIN_RUN,
                    limit: int = MAX_RUNS) -> tuple:
    """(runs, dropped) — maximal spans of printable/whitespace bytes.

    Takes the ALREADY-TRANSLATED buffer (see `_printable_mask`), because the
    printable-ratio feature needs the same translate and a 64 KiB translate
    plus its allocation is worth avoiding on the hot path.

    The empty list is reachable only for a genuinely non-textual buffer — never
    because a parse failed.

    Selection under the item cap is a stride over the whole window, never a
    prefix — see MAX_VALUES. The `split` is C and materialising every piece is
    cheap; it is the per-piece Python loop that costs, so the stride is applied
    to the loop index, which is what bounds the work.
    """
    if not translated:
        return [], 0
    total = translated.count(b"\x00") + 1
    stride = _stride_for(total, limit)
    runs = []
    dropped = 0
    for index, run in enumerate(translated.split(b"\x00")):
        if index % stride:
            # A candidate piece the stride chose not to examine. Counted
            # exactly, separately from pieces that were examined and turned
            # out to be too short.
            dropped += 1
            continue
        if len(run) >= min_len:
            runs.append(run)
    return runs, dropped


def _printable_mask(buf: bytes) -> bytes:
    """Translate so that printable/whitespace bytes pass through and every
    other byte becomes \\x00. The result serves BOTH the printable-ratio
    feature and the run layer, so the (allocating) translate happens once."""
    return buf.translate(PRINTABLE_TABLE)


def _printable_byte_ratio(translated: bytes) -> float:
    """Fraction of bytes that are printable ASCII or whitespace.

    Measured by counting separators in the translated mask, which avoids
    materialising the run list for a large binary buffer — a 64 KiB `split`
    on non-text data would otherwise allocate 64k empty strings just to answer
    a ratio. Takes the output of `_printable_mask`."""
    if not translated:
        return 0.0
    return 1.0 - (translated.count(b"\x00") / len(translated))


def _chunks(buf: bytes, size: int = CHUNK):
    for start in range(0, len(buf), size):
        yield buf[start:start + size]


#: Precomputed log2 for every histogram count up to SCAN_MAX.
#:
#: _entropy is the single hottest function in the extractor: it is called once
#: per 256-byte chunk of every scanned region, and a byte histogram has up to
#: 256 bins, so a 64 KiB body means ~70k terms. Calling math.log2 that many
#: times measured as ~44% of total extraction time. Indexing a list instead
#: turns each term into an arithmetic difference:
#:
#:     -p*log2(p)  ==  (count/total) * (log2(total) - log2(count))
#:
#: which also hoists log2(total) out of the loop. Every count is bounded by
#: SCAN_MAX because every region is truncated to SCAN_MAX before analysis;
#: _entropy still falls back to log2 if called with something larger.
_LOG2 = [0.0] * (SCAN_MAX + 1)
for _i in range(1, SCAN_MAX + 1):
    _LOG2[_i] = log2(_i)


def _entropy_uncached(counts, total: int) -> float:
    """Reference implementation, kept so the table version is verifiable."""
    if total <= 0:
        return 0.0
    acc = 0.0
    for count in counts.values():
        if count:
            p = count / total
            acc -= p * log2(p)
    return acc


def _entropy(counts, total: int) -> float:
    """Shannon entropy in bits per character, from a byte histogram."""
    if total <= 0:
        return 0.0
    if total > SCAN_MAX:
        return _entropy_uncached(counts, total)
    log_total = _LOG2[total]
    acc = 0.0
    for count in counts.values():
        if count:
            acc += (count / total) * (log_total - _LOG2[count])
    return acc


def _token_stats(buf: bytes) -> tuple:
    """(longest token length, distinct-token ratio) using the delimiter set.

    Both are C-level: one translate + one split. An empty buffer yields
    (0, 0.0) rather than raising."""
    if not buf:
        return 0, 0.0
    tokens = [t for t in buf.translate(TOKEN_TABLE).split(b"\x00") if t]
    if not tokens:
        return 0, 0.0
    return max(len(t) for t in tokens), len(set(tokens)) / len(tokens)


def _quote_ratio(buf: bytes) -> float:
    if not buf:
        return 0.0
    total = sum(buf.count(q) for q in QUOTE_BYTES)
    return total / len(buf)


def _symbol_ratio(counts: Counter, total: int) -> float:
    """Class 5 — printable non-alphanumeric, non-whitespace."""
    return (counts.get(5, 0) / total) if total else 0.0


# ---------------------------------------------------------------------------
# Value layers
# ---------------------------------------------------------------------------


def _split_pairs(buf: bytes, limit: int = MAX_VALUES) -> tuple:
    """(pairs, dropped) — `k=v` pairs from a query string or form body.

    Duplicate keys are preserved as separate pairs — `?id=1&id=2` yields two
    pairs, because collapsing them would hide parameter-pollution attempts
    behind a single averaged value. Only the FIRST `=` splits, so a value may
    itself contain `=`.

    A piece with no `=` is NOT a pair and is skipped. This matters more than it
    looks: if such pieces were returned as `(piece, b"")`, then any body
    without an `=` would produce a non-empty pair list holding a single EMPTY
    value, the caller's `if pairs:` guard would pass, and the delimiter-token
    fallback would never run — silently zeroing the entire value layer for
    every body that is not form-shaped. That is the hidden switch this design
    exists to prevent.

    Under the item cap, selection is a stride across the whole window rather
    than a prefix — see MAX_VALUES for why a prefix is steerable. `split` is C
    and materialising all pieces is cheap; the per-piece Python loop is the
    cost, so the stride bounds the loop and not the split.
    """
    total = buf.count(b"&") + 1
    stride = _stride_for(total, limit)
    pairs = []
    dropped = 0
    for index, piece in enumerate(buf.split(b"&")):
        # `=` is tested BEFORE the stride, not after. That ordering is what
        # makes `dropped` mean something: a skipped piece is only a loss if it
        # was a pair to begin with. Counting every skipped piece instead made
        # the counter report a flood of "dropped items" for a token body with
        # no `=` anywhere in it - and because the token fallback then wins,
        # that number was thrown away, so the item cap reported nothing at all
        # on exactly the input it exists for. `in` on bytes is a C scan, so
        # testing it first costs the same as testing it second.
        if b"=" not in piece:
            continue
        if index % stride:
            dropped += 1
            continue
        key, _, value = piece.partition(b"=")
        pairs.append((key, value))
    return pairs, dropped


def _json_leaves(buf: bytes) -> list:
    """String leaves of a JSON body, or [] if it is not JSON we can walk.

    Depth and node count are capped so hostile input degrades to the delimiter
    fallback instead of exhausting the stack."""
    stripped = buf.lstrip(b" \t\r\n")
    if not stripped or stripped[:1] not in (b"{", b"["):
        return []
    try:
        parsed = json.loads(buf.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return []

    leaves = []
    stack = [(parsed, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES or depth > MAX_JSON_DEPTH:
            return []
        if isinstance(node, str):
            leaves.append(node.encode("utf-8", errors="replace"))
        elif isinstance(node, dict):
            # Keys are themselves attacker-controlled strings, so they join the
            # leaf population. They must NOT be pushed back onto the stack:
            # only values get walked from here.
            for key, value in node.items():
                leaves.append(str(key).encode("utf-8", errors="replace"))
                stack.append((value, depth + 1))
        elif isinstance(node, list):
            for value in node:
                stack.append((value, depth + 1))
        elif node is not None:
            # Scalars become their decimal text. `json.dumps` would also work
            # but costs a full serialise call PER SCALAR, and a JSON array of
            # 1200 numbers is a realistic (and attacker-reachable) input that
            # made json.dumps the single hottest line on this path.
            leaves.append(str(node).encode("ascii", errors="replace"))
    return leaves


def _capped(items: list, limit: int = MAX_VALUES) -> tuple:
    """(items, dropped) with a stride, never a prefix. See MAX_VALUES."""
    total = len(items)
    stride = _stride_for(total, limit)
    if stride == 1:
        return items, 0
    return items[::stride], total - len(items[::stride])


def _region_values(buf: bytes, pairs=None, pairs_dropped: int = 0) -> tuple:
    """(values, dropped) for one region, always falling back rather than giving up.

    Order: JSON leaves -> `k=v` pairs -> delimiter tokens -> the whole buffer.
    A parse failure is never a reason to return nothing.

    Every layer is capped at MAX_VALUES, with the stride selection rule
    described there.

    `pairs` may be passed in when the caller has already split them, which
    `extract_features` does — the pair list is needed twice (for the structural
    features and for the value layer), and splitting a 64 KiB body twice was
    measuring as a large share of total extraction cost.
    """
    if not buf:
        return [], 0
    if pairs is None:
        pairs, pairs_dropped = _split_pairs(buf)
    leaves = _json_leaves(buf)
    if leaves:
        return _capped(leaves)
    if pairs:
        values, extra = _capped([value for _, value in pairs])
        return values, pairs_dropped + extra
    tokens = [t for t in buf.translate(TOKEN_TABLE).split(b"\x00") if t]
    if tokens:
        return _capped(tokens)
    return [buf], 0


def body_values(buf: bytes) -> list:
    """Values from a body region. See `_region_values`, which this wraps."""
    return _region_values(buf)[0]


def query_values(buf: bytes) -> list:
    """Values from a query region. Duplicates preserved as separate pairs.

    Capped at MAX_VALUES, as in body_values."""
    if not buf:
        return []
    pairs, truncated = _split_pairs(buf)
    if pairs:
        values, _ = _capped([value for _, value in pairs])
        return values
    tokens = [t for t in buf.translate(TOKEN_TABLE).split(b"\x00") if t]
    if tokens:
        return _capped(tokens)[0]
    return [buf]


# ---------------------------------------------------------------------------
# Cheap all-item pass + top-K selection
# ---------------------------------------------------------------------------


def _cheap(buf: bytes) -> tuple:
    """(length, digit, upper, lower, whitespace, symbol) counts for one item.

    One translate + five counts, so this is affordable for EVERY value — the
    dilution defence depends on all items being measured, not just the top-K.
    """
    if not buf:
        return (0, 0, 0, 0, 0, 0)
    return (len(buf),) + _class_counts(buf)


#: Column offsets within a `_prefilter` row.
_ROW_INDEX, _ROW_BUF, _ROW_LEN, _ROW_SYMBOL, _ROW_PCT = range(5)


def _prefilter(items: list) -> list:
    """One cheap pass over every item: (index, buf, length, symbol, percent).

    Computed ONCE and shared. Both the all-item aggregates and the top-K
    ranking need per-item length and symbol density; the first version of this
    module computed them independently, so a 4000-parameter body built 8000
    byte-class histograms and measured 140 ms. Sharing the pass is what takes
    that under the ceiling, and it cannot change the features — same numbers,
    computed once.
    """
    rows = []
    for index, buf in enumerate(items):
        if not buf:
            rows.append((index, buf, 0, 0, 0))
            continue
        length, _, _, _, _, symbol = _cheap(buf)
        rows.append((index, buf, length, symbol, buf.count(b"%")))
    return rows


def _top_k(rows: list, k: int = TOP_K) -> list:
    """Pick the items worth full (expensive) feature computation.

    Takes `_prefilter` rows, not raw items, so the cheap pass is not repeated.

    The union of three rankings, not one, so a payload that defeats any
    single heuristic is still measured:
      * most symbol-dense   — catches punctuation-heavy injection
      * longest             — catches long encoded blobs
      * most percent signs  — catches encoding-based evasion
    A known, pre-registered evasion: an all-alphanumeric payload spread across
    more than `k` parameters, where every ranking looks alike.
    """
    if len(rows) <= k:
        return rows
    by_symbol = sorted(rows, key=lambda r: (-r[_ROW_SYMBOL], -r[_ROW_LEN]))[:k]
    by_length = sorted(
        rows, key=lambda r: (-r[_ROW_LEN], -r[_ROW_SYMBOL]))[: max(2, k // 4)]
    by_pct = sorted(
        rows, key=lambda r: (-r[_ROW_PCT], -r[_ROW_SYMBOL]))[: max(2, k // 4)]
    chosen = {r[_ROW_INDEX] for r in by_symbol}
    chosen |= {r[_ROW_INDEX] for r in by_length}
    chosen |= {r[_ROW_INDEX] for r in by_pct}
    return [row for row in rows if row[_ROW_INDEX] in chosen]


# ---------------------------------------------------------------------------
# Encoding measurement (RAW -> DECODED)
# ---------------------------------------------------------------------------


def _decode_metrics(buf: bytes) -> dict:
    """Percent-decoding depth, cap-hit flag and signed length delta.

    Computed on the decode-candidate chunks only (the chunks with the most
    `%` signs), which bounds the Python-level decode work. `depth` counts
    passes that actually changed the text, so a string that is already plain
    reports depth 0 rather than 1.
    """
    if not buf:
        return {"depth": 0, "hit_cap": 0.0, "len_delta": 0.0}
    current = buf.decode("utf-8", errors="replace")
    start_len = len(current)
    depth = 0
    for _ in range(MAX_DECODE_DEPTH):
        try:
            nxt = unquote_plus(current, errors="replace")
        except Exception:
            break
        if nxt == current:
            break
        current = nxt
        depth += 1
    return {
        "depth": float(depth),
        "hit_cap": 1.0 if depth == MAX_DECODE_DEPTH else 0.0,
        "len_delta": float(len(current) - start_len),
    }


def _encoding_features(prefix: str, buf: bytes, out: dict) -> None:
    """Encoding features for one region, as chunk maxima.

    The `%`-density scan is C-level over every chunk, so padding the front of
    a body cannot hide encoding. Only the top DECODE_CANDIDATE_CHUNKS get the
    Python-level decode measurement.
    """
    if not buf:
        out[f"{prefix}_pct_ratio"] = 0.0
        out[f"{prefix}_double_encoded_ratio"] = 0.0
        out[f"{prefix}_decode_depth"] = 0.0
        out[f"{prefix}_decode_hit_cap"] = 0.0
        out[f"{prefix}_decode_len_delta"] = 0.0
        return

    scored = []
    for index, chunk in enumerate(_chunks(buf)):
        if not chunk:
            continue
        signs = chunk.count(b"%")
        double = chunk.count(b"%25")
        length = len(chunk)
        scored.append((signs / length, double / length, signs, index, chunk))
        out[f"{prefix}_pct_ratio"] = max(out.get(f"{prefix}_pct_ratio", 0.0), signs / length)
        out[f"{prefix}_double_encoded_ratio"] = max(
            out.get(f"{prefix}_double_encoded_ratio", 0.0), double / length
        )

    if not scored:
        out[f"{prefix}_pct_ratio"] = 0.0
        out[f"{prefix}_double_encoded_ratio"] = 0.0
        out[f"{prefix}_decode_depth"] = 0.0
        out[f"{prefix}_decode_hit_cap"] = 0.0
        out[f"{prefix}_decode_len_delta"] = 0.0
        return

    scored.sort(key=lambda s: (-s[0], s[3]))
    best = {"depth": 0, "hit_cap": 0.0, "len_delta": 0.0}
    for entry in scored[:DECODE_CANDIDATE_CHUNKS]:
        metrics = _decode_metrics(entry[4])
        if metrics["depth"] > best["depth"]:
            best = metrics
        elif metrics["depth"] == best["depth"] and abs(metrics["len_delta"]) > abs(
            best["len_delta"]
        ):
            best = metrics
    out[f"{prefix}_decode_depth"] = float(best["depth"])
    out[f"{prefix}_decode_hit_cap"] = float(best["hit_cap"])
    out[f"{prefix}_decode_len_delta"] = float(best["len_delta"])


# ---------------------------------------------------------------------------
# Feature name contract
# ---------------------------------------------------------------------------


def _build_feature_names() -> tuple:
    names = []

    # Region sizes (RAW, full region — never truncated, so `*_len` is truthful
    # even when the scan cap hides the tail).
    names += ["p_len", "q_len", "b_len", "total_len"]

    # Scan coverage: what fraction of each region was actually analysed.
    names += ["q_scanned_ratio", "b_scanned_ratio"]

    # Printable ratio: MEASURED text-ness. A binary body scores low because
    # its bytes are binary, not because a header said so.
    names += ["q_printable_ratio", "b_printable_ratio"]

    # Composition per region: max over chunks of each class ratio.
    for prefix in ("q", "b"):
        names += [
            f"{prefix}_digit_ratio",
            f"{prefix}_upper_ratio",
            f"{prefix}_lower_ratio",
            f"{prefix}_ws_ratio",
            f"{prefix}_symbol_ratio",
            f"{prefix}_quote_ratio",
            f"{prefix}_entropy_max",
        ]

    # Structure: pairs, duplicates, and the all-values cheap aggregates.
    names += [
        "pair_count",
        "dup_key_count",
        "key_len_max",
        "value_count",
        "value_len_max",
        "value_len_mean",
        "value_symbol_ratio_max",
        "junk_with_specials_count",
        "value_density_b0",
        "value_density_b1",
        "value_density_b2",
        "value_density_b3",
    ]

    # Value layer, top-K only, with intra-value chunk maxima.
    #
    # There is deliberately no value_entropy_chunk_max. It was measured as the
    # weakest signal in the set: a 35-byte payload inside a 256-byte chunk
    # scores ~1.17 bits/char, because the filler dominates the histogram, so
    # the feature barely moves when a payload is present. The chunk *density*
    # maxima below do not have that failure mode — a density maximum cannot be
    # lowered by adding filler — and they cost a fraction as much, being pure
    # `count` calls with no histogram and no Python loop. Keeping a feature
    # that is both expensive and insensitive is the kind of thing that survives
    # review only because nobody measured it.
    names += [
        "value_entropy_max",
        "value_symbol_chunk_max",
        "value_quote_chunk_max",
        "value_token_len_max",
        "value_token_diversity_min",
    ]

    # Run layer for opaque bodies: the per-value defence when there is no
    # parseable structure at all.
    names += [
        "run_count",
        "run_len_max",
        "run_entropy_max",
        "run_symbol_chunk_max",
        "run_token_diversity_min",
    ]

    # Encoding, per region. Path depth carries PATH_PRE_DECODED_PASSES and is
    # therefore not directly comparable to query depth — see the spec.
    names += [
        "p_decode_depth",
        "q_pct_ratio",
        "q_double_encoded_ratio",
        "q_decode_depth",
        "q_decode_hit_cap",
        "q_decode_len_delta",
        "b_pct_ratio",
        "b_double_encoded_ratio",
        "b_decode_depth",
        "b_decode_hit_cap",
        "b_decode_len_delta",
    ]

    return tuple(names)


#: The authoritative, ordered feature contract. `extract_features` returns
#: exactly these keys in exactly this order, and raises if it ever disagrees —
#: a silent reorder would misalign every weight in a trained model.
FEATURE_NAMES = _build_feature_names()


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------


def extract_features(regions: dict) -> dict:
    """Turn a request's three regions into the fixed feature vector.

    regions: {"path_text": str, "query_bytes": bytes, "body_bytes": bytes}
              — exactly utils.request_view.RequestView.regions()

    Returns a dict of FEATURE_NAMES -> float. Raises ValueError if the key
    set or order does not match the contract, which is a programming error
    and must never be papered over at the call site.
    """
    path_text = regions.get("path_text") or ""
    query_bytes = regions.get("query_bytes") or b""
    body_bytes = regions.get("body_bytes") or b""
    if isinstance(query_bytes, str):
        query_bytes = query_bytes.encode("utf-8", errors="ignore")
    if isinstance(body_bytes, str):
        body_bytes = body_bytes.encode("utf-8", errors="ignore")
    path_bytes = path_text.encode("utf-8", errors="ignore") if path_text else b""

    out = {}

    # --- region sizes (full, untruncated) ---------------------------------
    out["p_len"] = float(len(path_bytes))
    out["q_len"] = float(len(query_bytes))
    out["b_len"] = float(len(body_bytes))
    out["total_len"] = float(len(path_bytes) + len(query_bytes) + len(body_bytes))

    # --- scanned windows ---------------------------------------------------
    q_scan = query_bytes[:SCAN_MAX]
    b_scan = body_bytes[:SCAN_MAX]
    out["q_scanned_ratio"] = len(q_scan) / len(query_bytes) if query_bytes else 0.0
    out["b_scanned_ratio"] = len(b_scan) / len(body_bytes) if body_bytes else 0.0

    # --- printable ratio, measured on real bytes ---------------------------
    # The mask is computed once and shared with the run layer below.
    q_mask = _printable_mask(q_scan)
    b_mask = _printable_mask(b_scan)
    out["q_printable_ratio"] = _printable_byte_ratio(q_mask)
    out["b_printable_ratio"] = _printable_byte_ratio(b_mask)

    # --- composition per region, as chunk maxima ---------------------------
    for prefix, buf in (("q", q_scan), ("b", b_scan)):
        if not buf:
            for suffix in (
                "digit_ratio", "upper_ratio", "lower_ratio", "ws_ratio",
                "symbol_ratio", "quote_ratio", "entropy_max",
            ):
                out[f"{prefix}_{suffix}"] = 0.0
            continue
        best = {k: 0.0 for k in (
            "digit_ratio", "upper_ratio", "lower_ratio", "ws_ratio",
            "symbol_ratio", "quote_ratio", "entropy_max",
        )}
        for chunk in _chunks(buf, REGION_CHUNK):
            if not chunk:
                continue
            total = len(chunk)
            digit, upper, lower, ws, symbol = _class_counts(chunk, structural=True)
            best["digit_ratio"] = max(best["digit_ratio"], digit / total)
            best["upper_ratio"] = max(best["upper_ratio"], upper / total)
            best["lower_ratio"] = max(best["lower_ratio"], lower / total)
            best["ws_ratio"] = max(best["ws_ratio"], ws / total)
            best["symbol_ratio"] = max(best["symbol_ratio"], symbol / total)
            best["quote_ratio"] = max(best["quote_ratio"], _quote_ratio(chunk))
            best["entropy_max"] = max(
                best["entropy_max"], _entropy(Counter(chunk), total)
            )
        for key, value in best.items():
            out[f"{prefix}_{key}"] = value

    # --- structure ---------------------------------------------------------
    q_pairs, q_pairs_cut = _split_pairs(q_scan) if q_scan else ([], False)
    b_pairs, b_pairs_cut = _split_pairs(b_scan) if b_scan else ([], False)
    all_pairs = q_pairs + b_pairs
    out["pair_count"] = float(len(all_pairs))
    key_counts = Counter(key for key, _ in all_pairs)
    out["dup_key_count"] = float(sum(1 for c in key_counts.values() if c > 1))
    out["key_len_max"] = float(max((len(k) for k, _ in all_pairs), default=0))

    # The value and run layers read the SCANNED window, not the full region.
    # They used to read the full body, which contradicted SCAN_MAX's documented
    # contract ("bytes beyond this are NOT analysed") and cost 13x more on a
    # 1 MiB body than on a 64 KiB one — a 1 MiB body is reachable in production
    # because MAX_CONTENT_LENGTH permits it. A consequence worth stating: a
    # JSON body larger than the scan window no longer parses, so it is analysed
    # as delimiter tokens instead of as structured leaves. That is a loss of
    # structure, reported through `b_scanned_ratio`, in exchange for the cap
    # actually meaning something.
    q_values, q_values_cut = _region_values(q_scan, q_pairs, q_pairs_cut)
    b_values, b_values_cut = _region_values(b_scan, b_pairs, b_pairs_cut)
    values = q_values + b_values
    b_runs, b_runs_cut = _printable_runs(b_mask)
    q_runs, q_runs_cut = _printable_runs(q_mask)
    runs = b_runs + q_runs

    # Dropped items mean the value/run layers saw a sample rather than the whole
    # window, so it is counted as both an event and a magnitude. The per-region
    # values already carry their pair-layer drops (they are handed the pair
    # list in), so those are not added again here.
    dropped_total = q_values_cut + b_values_cut + b_runs_cut + q_runs_cut
    if dropped_total:
        record(REASON_ITEMS_TRUNCATED)
        record_dropped(REASON_ITEMS_TRUNCATED, dropped_total)

    out["value_count"] = float(len(values) + len(runs))

    # --- all-values cheap aggregates (no top-K here, by design) ------------
    value_rows = _prefilter(values)
    lengths = []
    symbol_max = 0.0
    bands = [0, 0, 0, 0]
    junk_with_specials = 0
    for _index, _buf, length, symbol, _pct in value_rows:
        lengths.append(length)
        density = symbol / length if length else 0.0
        symbol_max = max(symbol_max, density)
        band = 0
        for index, edge in enumerate(DENSITY_BANDS):
            if density >= edge:
                band = index + 1
        bands[band] += 1
        # "Junk with specials": looks like an ordinary word but carries at
        # least one symbol. This is the dilution bucket — a payload smuggled
        # in among word-like values.
        if symbol >= 1 and length >= 8 and density < DENSITY_BANDS[0]:
            junk_with_specials += 1

    out["value_len_max"] = float(max(lengths, default=0))
    out["value_len_mean"] = float(sum(lengths) / len(lengths)) if lengths else 0.0
    out["value_symbol_ratio_max"] = symbol_max
    out["junk_with_specials_count"] = float(junk_with_specials)
    for index in range(4):
        out[f"value_density_b{index}"] = float(bands[index])

    # --- value layer, top-K, with intra-value chunk maxima -----------------
    selected = _top_k(value_rows)
    value_stats = {
        "value_entropy_max": 0.0,
        "value_symbol_chunk_max": 0.0,
        "value_quote_chunk_max": 0.0,
        "value_token_len_max": 0.0,
        "value_token_diversity_min": 1.0,
    }
    saw_value = False
    for _index, value, _length, _symbol, _pct in selected:
        if not value:
            continue
        saw_value = True
        value_stats["value_entropy_max"] = max(
            value_stats["value_entropy_max"], _entropy(Counter(value), len(value))
        )
        token_len, diversity = _token_stats(value)
        value_stats["value_token_len_max"] = max(
            value_stats["value_token_len_max"], float(token_len)
        )
        value_stats["value_token_diversity_min"] = min(
            value_stats["value_token_diversity_min"], diversity
        )
        for chunk in _chunks(value):
            if not chunk:
                continue
            total = len(chunk)
            _d, _u, _l, _w, symbol = _class_counts(chunk)
            value_stats["value_symbol_chunk_max"] = max(
                value_stats["value_symbol_chunk_max"], symbol / total
            )
            value_stats["value_quote_chunk_max"] = max(
                value_stats["value_quote_chunk_max"], _quote_ratio(chunk)
            )
    if not saw_value:
        value_stats["value_token_diversity_min"] = 0.0
    out.update(value_stats)

    # --- run layer for opaque bodies ---------------------------------------
    selected_runs = _top_k(_prefilter(runs))
    run_stats = {
        "run_count": float(len(runs)),
        "run_len_max": float(max((len(r) for r in runs), default=0)),
        "run_entropy_max": 0.0,
        "run_symbol_chunk_max": 0.0,
        "run_token_diversity_min": 1.0,
    }
    saw_run = False
    for _index, run, _length, _symbol, _pct in selected_runs:
        if not run:
            continue
        saw_run = True
        _, diversity = _token_stats(run)
        run_stats["run_token_diversity_min"] = min(
            run_stats["run_token_diversity_min"], diversity
        )
        if run_stats["run_entropy_max"] == 0.0:
            run_stats["run_entropy_max"] = _entropy(Counter(run), len(run))
        for chunk in _chunks(run):
            if not chunk:
                continue
            total = len(chunk)
            _d, _u, _l, _w, symbol = _class_counts(chunk)
            run_stats["run_symbol_chunk_max"] = max(
                run_stats["run_symbol_chunk_max"], symbol / total
            )
    if not saw_run:
        run_stats["run_token_diversity_min"] = 0.0
    out.update(run_stats)

    # --- encoding ----------------------------------------------------------
    path_metrics = _decode_metrics(path_bytes)
    out["p_decode_depth"] = float(path_metrics["depth"] + PATH_PRE_DECODED_PASSES)
    _encoding_features("q", q_scan, out)
    _encoding_features("b", b_scan, out)

    # --- contract check ---------------------------------------------------
    produced = tuple(out.keys())
    if produced != FEATURE_NAMES:
        missing = set(FEATURE_NAMES) - set(produced)
        extra = set(produced) - set(FEATURE_NAMES)
        raise ValueError(
            "feature vector does not match FEATURE_NAMES — "
            f"missing={sorted(missing)} unexpected={sorted(extra)} "
            f"order_ok={set(missing) == set(extra) == set()}"
        )
    return out


def feature_vector(regions: dict) -> list:
    """The feature vector as a plain list, in FEATURE_NAMES order."""
    values = extract_features(regions)
    return [float(values[name]) for name in FEATURE_NAMES]
