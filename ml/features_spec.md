# ML feature specification — Phase 1

The authoritative contract is `FEATURE_NAMES` in `ml/features.py`. This
document explains every feature in it.
`tests/test_ml_features.py` asserts that the rows below match
`FEATURE_NAMES` exactly — same set, same count — so this file cannot drift
away from the code without a test failure.

## Scope and the one rule that shapes everything

ML reads **the bytes of the request path, the query string, and the body**.
It does not read headers, does not read the HTTP method, and does not read
any declared content type.

Those exclusions are not incidental:

* **Headers** were dropped because `header_count` leaked the corpus
  generator's templates, and because header values carry cookies and
  bearer tokens. The residual cost is that one rule detector
  (`detectors/xxe.py`, which gates on `Content-Type`) has a surface ML does
  not see. XXE is therefore reported separately and excluded from the
  primary ΔRecall test.
* **Method** is client-declared and trivially switchable, and it was decided
  by generator templates rather than by security signal.
* **Content type** is client-declared, so branching on it would hand the
  sender a switch that turns features off.

The governing rule:

> A feature may be **augmented** by measured structure, never **gated** by
> declared structure.

No feature is ever assigned a sentinel. Zero is always a real measurement.
Every value layer below is defined for every input; a parse failure produces
a fallback, never an absence.

## Representation

| Region | Representation available | Consequence |
|---|---|---|
| path | **DECODED only.** WSGI percent-decodes `PATH_INFO` before the app runs, so the raw request-target does not exist at this layer and cannot be reconstructed | Path features are DECODED. `p_decode_depth` carries `PATH_PRE_DECODED_PASSES = 1`, so it is **not** directly comparable to `q_decode_depth` |
| query | **RAW**, exactly as received | Encoding features are meaningful here |
| body | **RAW** with respect to percent-encoding, but already content-decoded (gunzip) by `get_request_body()` | A gzip body is measured after decompression. If decompression failed, the raw compressed bytes are measured and `b_printable_ratio` reflects that |

## Scan bounds

`SCAN_MAX` is a hard bound on **every** layer, not just region composition.
An earlier version applied it only to the region-composition pass while the
pair and value layers read the full body, which contradicted the "bytes
beyond this are NOT analysed" contract and cost 13x more on a 1 MiB body than
on a 64 KiB one. With the value layer also bounded, 17x the bytes costs 1.26x
the time on an identical analysed window (`tests/test_ml_latency.py`).

| Constant | Value | Effect |
|---|---|---|
| `SCAN_MAX` | 65536 | Bytes analysed per region, from the start. Bytes beyond are **not** analysed by any layer. With the default `MAX_CONTENT_LENGTH` of 1 MiB, a payload in the last ~94% of a maximal body is invisible to ML. Reported as its own evaluation bucket, not hidden. Consequence: a JSON body larger than the window no longer parses, so it is analysed as delimiter tokens instead of structured leaves — a loss of structure visible in `b_scanned_ratio` |
| `MIN_RUN` | 12 | Shortest printable span treated as a run |
| `CHUNK` | 64 | Piece size for the intra-value and intra-run dilution maxima. Reduced from 256 after measurement: the chunk maxima work on *density*, so 4x finer resolution is nearly free (pure `count` calls), and 256 let a payload straddling a boundary be diluted in both halves |
| `REGION_CHUNK` | 256 | Piece size for the region composition and entropy pass. Kept coarser deliberately: this pass covers the whole window, so at 64 it would be 1024 chunks per region, each needing a 256-bin histogram and a Python entropy loop — the hottest code in the extractor. Region bulk needs no finer resolution than the value layer already provides |
| `TOP_K` | 8 | Items per layer receiving expensive features. Set by measurement — see `tests/test_ml_latency.py` |
| `MAX_VALUES` / `MAX_RUNS` | 8192 / 8192 | Hard item caps. **Justified by measurement**: a 64 KiB form body holds ~6500 pairs, so an ordinary maximal-size request is analysed *completely* and the cap binds only on deliberate floods. The cheap byte-class pass costs ~6 C calls per item — 2.8 ms for 2600 realistic values, 33 ms for the degenerate case of 32768 single-byte items |
| `MAX_VALUES` selection | stride | `stride = ceil(estimated_items / MAX_VALUES)`; examine item `i` iff `i mod stride == 0`. **Never a prefix**, because a prefix is steerable: a payload at index ≥ cap is invisible on every request, every time. Selection reads item *index* only, never content, so an attacker cannot promote or demote their payload by changing its bytes. Dropped items are counted as an event *and* a magnitude (`failopen.record_dropped`) and form the `beyond_item_cap` evaluation bucket. Residual limitation: a determined attacker who knows the scheme can compute sampled indices and hide one payload in a gap; closing that needs either a content-derived key (steerable) or randomness (unreproducible, so train/serve parity becomes untestable). Uniform stride is the best available trade |
| `MAX_DECODE_DEPTH` | 3 | Percent-decoding passes, so a 4×-encoded payload is visible via `*_decode_hit_cap` rather than silently truncated |
| `DECODE_CANDIDATE_CHUNKS` | 2 | Chunks receiving Python-level decode measurement, chosen by `%` density |
| `MAX_JSON_DEPTH` / `MAX_JSON_NODES` | 24 / 4096 | Hostile JSON degrades to delimiter tokens instead of exhausting the stack |

### What the item caps cost

The cap is the one place where the latency budget wins over completeness, and
it is chosen so that ordinary traffic never reaches it (see `MAX_VALUES`
above). When it does bind, selection is a uniform stride across the whole
window, so:

- A payload beyond the cap is **not** deterministically invisible the way it
  would be behind a prefix. Every position is covered identically.
- The attacker must pad to the cap on **every** request, which makes the attack
  expensive, fixed-cost and statistically distinctive — and a distinctive
  request profile is itself signal.
- The run layer and the region pass both still see the whole window, so a
  payload in a single oversized value is caught regardless. Asserted directly
  in `test_a_payload_in_one_long_value_survives_the_cap`.
- Dropped items are counted, so the blind spot is measurable in production
  rather than theoretical.

## Anti-dilution, in three places

A payload must not be hideable by making it a small minority of a large
amount of similar-looking data.

1. **Across values.** Every value up to the cap gets the cheap byte-class
   pass; the aggregates are `max` over items, never a ratio over one
   concatenation. 200 junk parameters cannot average a payload away. A density
   maximum cannot be lowered by adding more items, which is the property that
   makes this layer non-steerable.
2. **Inside a value.** Top-K values are split into `CHUNK`-byte pieces and
   the *chunk density* maxima are reported, so a payload in the middle of a
   padded value still registers.
3. **Across the body.** The run layer measures maximal printable spans
   independently, so random bytes around a payload do not dilute it.

Each has a corresponding test. The pre-registered residual evasions are an
**all-alphanumeric payload spread across more than `TOP_K` parameters**,
where every ranking heuristic looks alike, and **a payload landing in a stride
gap** in a flood large enough to engage the cap.

## Feature table

| Feature | Measures | Why it may carry signal | How calculated | Rep | Limitation |
|---|---|---|---|---|---|
| `p_len` | Path length in bytes | Traversal chains and long enum paths are longer than normal routes | `len(path_text.encode())` | DECODED | Long legitimate resource paths look identical |
| `q_len` | Query string length | Unusually long queries carry stacked or repeated injections | `len(query_bytes)`, full region, never truncated | RAW | A legitimate search with many facets is also long |
| `b_len` | Body length | Some attacks only fit in a body; some only in a short URL | `len(body_bytes)`, full region | RAW | Honest large uploads match it exactly |
| `total_len` | Sum of the three regions | Total request size is a coarse anomaly signal | sum of the above | mixed | Almost perfectly collinear with the three above; a pruning candidate |
| `q_scanned_ratio` | Fraction of the query actually analysed | Tells the model when a region was truncated, so a quiet verdict on a huge body is distinguishable from a quiet verdict on a small one | `min(1, SCAN_MAX/len)` | RAW | Always 1.0 below the cap, so it is mostly a truncation flag |
| `b_scanned_ratio` | Fraction of the body actually analysed | Same, for the body | same | RAW | Same |
| `q_printable_ratio` | Fraction of query bytes that are printable ASCII or whitespace | Measured text-ness. A binary blob in a query is unusual | `1 - nonprintable/len` via one `translate`+`count` | RAW | An encrypted or base64 parameter legitimately scores low |
| `b_printable_ratio` | Same for the body | Distinguishes a text body from an upload **by measurement, not by header** | same | RAW | A legitimate binary upload scores low, which is correct but uninformative |
| `q_digit_ratio` | Max share of digits in any query chunk | Payloads often mix literals into identifiers; pure words do not | class histogram, max over chunks | RAW | Version strings, IDs and dates are digit-dense |
| `q_upper_ratio` | Max share of uppercase | Mixed case appears in obfuscation; prose is lowercase | class histogram, max over chunks | RAW | Acronyms and base64 fragments are uppercase |
| `q_lower_ratio` | Max share of lowercase | The complement of the above; separates prose from symbols | class histogram, max over chunks | RAW | Weak alone; likely a pruning candidate against `q_upper_ratio` |
| `q_ws_ratio` | Max share of whitespace | Long whitespace runs can pad or split payloads | class histogram, max over chunks | RAW | Pretty-printed JSON is whitespace-dense |
| `q_symbol_ratio` | Max share of **payload** punctuation, excluding URL syntax | Punctuation density separates injection from prose. `= & ; + ?` are excluded because they appear in every parameterised benign request | region class table, max over chunks | RAW | Counters and hashes are punctuation-dense |
| `q_quote_ratio` | Max share of quote characters | Quote-breaking is the commonest injection opener | 3 × `bytes.count`, max over chunks | RAW | Benign JSON and prose quoting |
| `q_entropy_max` | Max Shannon entropy over query chunks | Obfuscated and encoded payloads are high-entropy; natural language is not | `Counter` histogram, max over chunks | RAW | Base64 tokens and JWTs are high-entropy and benign |
| `b_digit_ratio` | Max digit share over body chunks | As `q_digit_ratio`, for bodies | class histogram, max over chunks | RAW | Same |
| `b_upper_ratio` | Max uppercase share over body chunks | As `q_upper_ratio`, for bodies | class histogram, max over chunks | RAW | Same |
| `b_lower_ratio` | Max lowercase share over body chunks | As `q_lower_ratio`, for bodies | class histogram, max over chunks | RAW | Same |
| `b_ws_ratio` | Max whitespace share over body chunks | As `q_ws_ratio`, for bodies | class histogram, max over chunks | RAW | Same |
| `b_symbol_ratio` | Max payload-punctuation share over body chunks | As `q_symbol_ratio`, for bodies | class histogram, max over chunks | RAW | Same |
| `b_quote_ratio` | Max quote share over body chunks | As `q_quote_ratio`, for bodies | 3 × `bytes.count`, max over chunks | RAW | Same |
| `b_entropy_max` | Max entropy over body chunks | As `q_entropy_max`, for bodies | `Counter` histogram, max over chunks | RAW | Same |
| `pair_count` | Number of `key=value` pairs across query and form-shaped body | Parameter count is a crude structural signal; also bounds the dilution attack | split on `&`, then first `=` | RAW | A form-heavy app legitimately has many pairs |
| `dup_key_count` | Keys appearing more than once | HTTP parameter pollution is an attack technique in its own right, and a duplicate key is a measurable trace of it | `Counter` over keys, count of keys with count > 1 | RAW | Framework-generated duplicate keys occur benignly |
| `key_len_max` | Longest parameter name | Very long names are unusual and can carry padding | `max(len(key))` | RAW | Weak; a pruning candidate |
| `value_count` | Total values across all three layers | Distinguishes "one long value" from "many short values", which behave very differently | `len(values) + len(runs)` | RAW | Doubles as a count of runs, so a binary body inflates it |
| `value_len_max` | Longest value | Long single values carry stacked payloads | `max(len(v))` over the value layer | RAW | A legitimate base64 blob is one long value |
| `value_len_mean` | Mean value length | Separates "one big value among small ones" from a uniform set | mean of value lengths | RAW | Averages are exactly what dilution attacks target, which is why `max` features exist alongside |
| `value_symbol_ratio_max` | Highest payload-punctuation density of any single value | The core dilution-resistant composition signal | value class table, `max` over all values | mixed | A single legitimate value full of punctuation |
| `junk_with_specials_count` | Values that look like ordinary words but carry ≥1 symbol, and are ≥8 bytes | The specific shape of a payload hidden among word-like values | count where `0 < symbol_density < 0.05` and `len ≥ 8` | RAW | Catches only that particular dilution pattern; the density bands cover the rest |
| `value_density_b0` | Values with symbol density below 5% | Density band counts over **all** values, not top-K, so dilution shows up as a band shift | banded count | RAW | Bands are arbitrary thresholds; Gate 3 pruning may merge them |
| `value_density_b1` | Values with density in [5%, 20%) | as above | banded count | RAW | as above |
| `value_density_b2` | Values with density in [20%, 50%) | as above | banded count | RAW | as above |
| `value_density_b3` | Values with density ≥ 50% | as above | banded count | RAW | as above |
| `value_entropy_max` | Highest entropy of any single value | Obfuscation concentrated in one value | `Counter` over each top-K value | mixed | A benign encrypted field matches it |
| `value_symbol_chunk_max` | Highest punctuation density of any `CHUNK`-byte piece inside a value | The primary intra-value dilution defence — a filler byte cannot lower a density maximum | chunked class histogram, max | mixed | A payload straddling two chunk boundaries is diluted within each. `CHUNK` is 64 precisely to keep that window small |
| `value_quote_chunk_max` | Highest quote density of any `CHUNK`-byte piece inside a value | Intra-value dilution defence for the quote signal | chunked `count`, max | mixed | as above |
| `value_token_len_max` | Longest whitespace/delimiter-delimited token in any value | Injected statements and paths contain long unbroken tokens that prose does not | `translate`+`split`, `max` | mixed | Long URLs and file paths are legitimately long tokens |
| `value_token_diversity_min` | Lowest distinct-token ratio in any value | Repetition (`OR OR OR`, `admin admin`) is a low-diversity signature | `len(set(tokens))/len(tokens)`, min | mixed | A legitimately repetitive value (CSV row, repeated char) scores low |
| `run_count` | Number of printable runs ≥ `MIN_RUN` | Separates a structured body from one containing text islands | `translate`+`split` on the scanned window | RAW | A binary body has few runs; counted over query **and** body together |
| `run_len_max` | Longest printable run | A text island long enough to hold a payload is more interesting than a short one | `max(len(run))` | RAW | Whitespace is inside a run by design, so a formatted text file is one long run |
| `run_entropy_max` | Highest entropy of any run | The per-value defence for bodies with no parseable structure | `Counter` over top-K runs | RAW | Same as `value_entropy_max` |
| `run_symbol_chunk_max` | Highest punctuation density of any `CHUNK`-byte piece inside any run | Intra-run dilution defence | chunked class histogram, max | RAW | as above |
| `run_token_diversity_min` | Lowest distinct-token ratio in any run | Repetition inside an opaque text island | min over top-K runs | RAW | as above |
| `p_decode_depth` | Percent-decoding passes on the path, plus 1 for the server's own pass | Multi-layer encoding evasion; the offset makes it comparable in spirit to the query | iterative `unquote_plus`, `+ PATH_PRE_DECODED_PASSES` | DECODED | The `+1` is a plumbing fact, so this is **not** numerically comparable to `q_decode_depth` |
| `q_pct_ratio` | Highest share of `%` signs in any query chunk | Percent-encoding is the commonest evasion wrapper | `bytes.count(b'%')` per chunk, max | RAW | Legitimate clients percent-encode heavily; this is a *relative* signal only |
| `q_double_encoded_ratio` | Highest share of `%25` in any query chunk | Double-encoding exists to defeat single-decode detectors specifically | `count(b'%25')` per chunk, max | RAW | Rare in benign traffic, which is the point |
| `q_decode_depth` | Decoding passes that actually changed the text | Measures obfuscation layering directly | iterative `unquote_plus` on the `%`-densest chunks | RAW→DECODED | Computed on at most 2 chunks, so encoding in a low-`%` chunk is missed |
| `q_decode_hit_cap` | 1 when decoding stopped at `MAX_DECODE_DEPTH` **and** was still changing | Distinguishes "plainly encoded" from "encoded more deeply than we look" | as above | RAW→DECODED | Rarely fires with a cap of 3; retained because raising the cap later would otherwise change meaning |
| `q_decode_len_delta` | Signed change in length across decoding | Percent-encoding always changes length; a large delta indicates heavy encoding | `len(decoded) - len(raw)` on top chunks | RAW→DECODED | Negative deltas occur with `+`-to-space conversion, so the sign is informative rather than the magnitude |
| `b_pct_ratio` | Highest `%` share in any body chunk | As `q_pct_ratio`, for bodies | per-chunk `count`, max | RAW | as above |
| `b_double_encoded_ratio` | Highest `%25` share in any body chunk | As `q_double_encoded_ratio`, for bodies | per-chunk `count`, max | RAW | as above |
| `b_decode_depth` | Decoding passes on the body | As `q_decode_depth`, for bodies | iterative `unquote_plus` | RAW→DECODED | as above |
| `b_decode_hit_cap` | Cap-hit flag for the body | As `q_decode_hit_cap` | as above | RAW→DECODED | as above |
| `b_decode_len_delta` | Signed length change for the body | As `q_decode_len_delta`, for bodies | as above | RAW→DECODED | as above |

## Measured cost

Median wall time on the development machine (CPython 3.14), from
`pytest tests/test_ml_latency.py -s`. Reproduce with `-s`; the numbers are
printed, not hard-coded.

| Input | ML extraction | Existing rule engine | ML as multiple |
|---|---|---|---|
| typical form request | 0.4 ms | 0.15 ms | ~2.5x |
| 64 KiB form, 4000 params | 31 ms | 66 ms | 0.5x |
| 64 KiB tokens, 4000 items | 20 ms | 17 ms | ~1.2x |
| 64 KiB binary noise | 24 ms | 33 ms | 0.7x |
| all three regions populated | 62 ms | 62 ms | ~1.0x |
| 64 KiB nested JSON | 5 ms | 7 ms | 0.7x |
| 100k-token parameter flood | 50 ms | — | item caps engaged |
| 1088 KiB body (17x window) | 44 ms | ~497 ms | 0.09x |

Two conclusions worth stating plainly:

- **ML is in the same order of magnitude as the system it is added to.** The
  ceiling in the latency test is therefore expressed as a multiple of the
  *measured rule engine on the identical request*, not as a flat number. An
  earlier flat 25 ms ceiling was an invented budget; measuring the existing
  engine showed it already costs 32–45 ms on these inputs.
- **ML is cheaper than the rules on large bodies**, because `SCAN_MAX` bounds
  it while the existing detectors read the whole body. On a maximal 1 MiB
  request ML adds ~9% of the total detection cost.

### What optimisation actually bought

The first working version measured 140 ms on a 4000-parameter body and 514 ms
on a 100k-token flood. Four changes, each measured:

| Change | Effect |
|---|---|
| `_prefilter` sharing one cheap pass between the all-item aggregates and the top-K ranking (they were computed independently, so every item paid twice) | 140 ms → 41 ms |
| `_entropy` log2 lookup table + hoisted `log2(total)` (207k `math.log2` calls were 44% of total time) | included above |
| `_class_counts` returning a plain 5-tuple via `translate` + 5 `count` instead of building a `Counter` per item | included above |
| `MAX_VALUES`/`MAX_RUNS` item caps, applied during construction | 514 ms → 50 ms |
| Value layer switched to the `SCAN_MAX` window | 1 MiB: 13x → 1.26x |
| Dropped `*_entropy_chunk_max`, `CHUNK` 256 → 64 | see the measured table above |

`TOP_K` is a quality/latency trade-off rather than a correctness requirement:
raising it 16x moves cost by less than 2x, because the cheap prefilter bounds
the expensive pass. That measurement is what justifies leaving it at 8.

## Feature count and pruning

55 features. This is deliberately **above** the 24–28 target from the plan,
because several of the later amendments (chunk maxima, density bands, the
junk-with-specials bucket, duplicate-key counting) added features that the
design requires.

It also went *down* by two during Gate 1, which is the more interesting
direction. `value_entropy_chunk_max` and `run_entropy_chunk_max` were removed:
measurement showed a 35-byte payload in a 256-byte chunk scores ~1.17
bits/char, because the filler dominates the histogram, so the feature barely
moved when a payload was present — while costing a 256-bin histogram and a
Python loop per chunk. The chunk *density* maxima have no such failure mode
and cost a fraction as much. A feature that is both expensive and insensitive
is worth less than no feature, because it still consumes a coefficient and a
place in the importance analysis.

`value_symbol_ratio_max` and the four `value_density_b*` features overlap
heavily, as do `q_lower_ratio` against `q_upper_ratio`, and
`total_len` against the three region lengths. **Pruning is a Gate 3 step,
performed on the training split only**: any pair with |r| > 0.9 loses the
less interpretable member, the pruning table is committed, and coefficient
stability is then checked across 5 grouped splits plus 20 clustered bootstrap
refits. The "auditable coefficients" claim is only made if that stability
holds.

## What is deliberately absent

* Any detector score, confidence, risk score or keyword/pattern flag.
* `utils.normalize`, which lowercases and strips `/* */` comments. That is
  rule-side preprocessing; using it would smuggle signature knowledge into
  the "independent" feature set. This package implements its own decoding.
* Header count, User-Agent length, and any header value.
* The HTTP method.
* Any per-endpoint, per-IP or rate-limit state. Those are not
  request-derived, and temporal rule state would not generalise.
* A bigram or n-gram entropy. Single-character entropy is C-level; bigrams
  would cost an order of magnitude more for an unproven gain.
* A max-repeated-character-run feature. It needs a Python-level scan per
  item, which does not fit the latency budget, and `value_token_len_max` plus
  entropy already cover the repetition it would have caught.
