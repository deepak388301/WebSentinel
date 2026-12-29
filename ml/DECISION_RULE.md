# ML decision rule — Experiment A (rules vs ML vs combined)

Status: **pre-registered, not executed.** No model has been trained and no
evaluation has been run. Every threshold below is fixed *before* results are
seen, because a threshold chosen after seeing results is not a prediction.

This document is the commitment. If the experiment later needs a different
threshold, that is a new experiment with a new name, not an edit to this one.

---

## 1. What is being claimed

WebSentinel's existing detectors are rule-based: regexes, keyword lists and
hand-written signatures. This experiment asks one question:

> **Does a model trained only on measured request structure detect attacks the
> existing rules miss, without the false positives that would make it
> unusable in production?**

Three arms, scored on the same held-out requests:

| Arm | Definition |
|---|---|
| **A — rules only** | Current detector output. The control |
| **B — ML only** | The model, thresholded, with all rules removed |
| **C — combined** | Union of A and B |

Arm C is reported for completeness. **It is not a candidate for shipping.** If
rules alone block an attack, ML adds nothing to that request; the only
requests where C differs from A are ones the rules missed, and on exactly those
requests a false positive blocks a legitimate request for no security gain. C
therefore cannot improve the operating point, and its apparent recall advantage
is an artefact of counting FP-for-FP as a trade.

The useful claim is narrow and falsifiable: **ΔRecall = Recall(B) − Recall(A),
at matched false-positive cost.** If ΔRecall is not materially positive, the
answer is "do not ship", and that is a successful experiment.

## 2. Non-negotiable constraints

These hold regardless of how the numbers come out.

1. **No rule leakage.** Features come only from the bytes of the request path,
   query string and body. No detector output, no regex, no keyword list, no
   `utils.normalize`. Enforced mechanically by
   `tests/test_ml_no_rule_leakage.py`, which scans the AST of every module in
   `ml/` — not by convention. Only `ml/evaluate.py` may import `detectors`,
   and only to consume arm A's output.
2. **No declared fields.** No headers, no HTTP method, no declared
   Content-Type. All are attacker-switchable. Features may be *augmented* by
   measured structure, never *gated* by declared structure.
3. **The model never blocks, in Phase 1.** Shadow mode only.
4. **Fail open.** Any ML error must not fail the request.

## 3. Metrics, defined before running

| Metric | Definition | Why this definition |
|---|---|---|
| **Recall** | Detected attacks / all attacks, per attack class | Reported **per class**, never pooled. A model that detects all SQLi and no XSS has a high pooled recall and is useless |
| **FP rate** | False positives / benign requests | The production cost. Denominator is *benign requests*, not total |
| **ΔRecall** | Recall(B) − Recall(A) | The headline number |
| **ΔFP** | FP rate at matched recall, or at the operating point | The cost side of the same trade |
| **p99 latency added** | Extractor + scorer, per request | Measured in `tests/test_ml_latency.py` |

Pooling is prohibited because the class mix of a synthetic corpus does not
resemble production traffic, so a pooled number rewards whichever class
happens to dominate the synthetic set.

### Benign traffic is the hard part

The riskiest outcome is not "ML fails to detect" — it is "ML flags benign
traffic". A WAF that blocks legitimate requests is an outage. The benign set
must therefore include traffic that *looks* attack-adjacent, because that is
where a structure-based model will misfire:

- Base64 blobs, JWTs, compressed/encoded API payloads
- SQL and shell *text* sent as legitimate data (a dev tool, an admin console)
- Minified JS, source code, templating syntax
- Long parameterised forms, file-upload metadata, boundary-delimited bodies

## 3a. Latency budget (pre-registered, SET AFTER GATE 1 MEASUREMENTS, NOW FROZEN)

**Status: set after Gate 1 measurements, and frozen.** These numbers were
measured, recorded here, and are not to be adjusted in response to later
results. Changing a ceiling after seeing arm B's performance converts a
pre-registration into a target. Any future change requires a version bump to
this section, a new SHA-256 in the evaluation manifest, and an explicit note of
what result motivated it.

| Size class | Measured p50 / p95 / p99 (added ms) | Absolute ceiling |
|---|---|---|
| Small typical (≤ 1 KiB) | 0.22 / 0.26 / 0.30 | **5 ms** |
| Large / adversarial (64 KiB – 1 MiB) | 26–102 / 43–118 / 44–119 | **150 ms** |

Rules for how this is enforced, and why:

- **The absolute ceiling is the contract.** It is asserted. It does not move
  because some other component got slower.
- **The ratio to the existing rule engine is informational.** It is printed on
  every run and never asserted. The rule engine is not under this
  experiment's control, so a ratio assertion means a change *there* can fail a
  test *here* — which is how a suite starts lying. The ratios are 0.04x–1.74x
  on the cases below; the spread is the argument for not asserting on them.
- **Noise floor: 1.0 ms.** Below this, per-call timer overhead dominates, so no
  relative or statistical claim is made. The small-class ceiling is absolute
  only for the same reason, and `test_small_requests_are_measurable_above_the_noise_floor`
  asserts the extractor is still fast enough to *measure* — a ceiling the
  measurement cannot resolve is not a ceiling.
- **64 KiB and 1 MiB share one ceiling** on purpose. They are the same code
  path: `SCAN_MAX` makes a 1 MiB body cost barely more than a 64 KiB one. A
  separate, laxer ceiling for 1 MiB would encode the absence of a bound as if
  it were a budget.
- **JSON structural exception.** Recorded as an explicit entry with a stated
  reason, because parsing and walking JSON has no regex equivalent in the
  existing detectors, so a like-for-like ratio is not meaningful. Validated by
  `test_every_structural_exception_states_a_reason`.

  Earlier drafts quoted "8.9 ms vs 6.6 ms, 1.34x" from `hostile_json_depth` at
  depth 64. That measurement was **wrong and has been removed**: at depth 64 the
  body is only ~400 bytes, so both arms sit near the noise floor and the ratio
  is not stable across runs — remeasuring gave 2.27x and 0.66x on p50 and p99
  respectively. A ratio quoted from a sub-millisecond comparison is not a
  measurement.

  Reconciled measurements at sizes where the comparison is real
  (p50/p95/p99 added ms):

  | Case | Body | ML | Rules | p50 ratio |
  |---|---|---|---|---|
  | deep nest d=400 | 2.4 KB | 3.23 / 3.36 / 3.42 | 1.36 / 1.38 / 1.42 | **2.40x** |
  | huge int, 100k digits | 100 KB | 23.2 / 24.9 / 24.9 | 48.4 / 50.2 / 50.2 | 0.48x |
  | 200 × 5000-digit ints | 1 MiB | 21.5 / 33.3 / 33.3 | 759 / 780 / 780 | 0.03x |

  So the honest statement is: **on deep nesting ML is genuinely ~2.4x the rule
  cost, and on large JSON integers it is 0.03x–0.48x — much cheaper.** The 2.4x
  case is the real one and is the exception; the 1.34x figure was measurement
  noise and is not repeated. The absolute ceiling applies to both.

  Two robustness facts, verified rather than assumed: nesting to depth 100000
  does not raise `RecursionError` (the walk is iterative and depth-capped), and
  integers beyond CPython's `int_max_str_digits` (4300) do not crash the
  extractor — `json.loads` refuses them, the parse fails, and the region falls
  back to delimiter tokens. A hostile integer degrades the analysis rather than
  raising out of the extraction path. Both are asserted in
  `tests/test_ml_latency.py::TestHostileJson`.

**This detector is not the system's latency problem.** On a maximal 1 MiB
request the existing rule engine costs ~497 ms p50 / ~912 ms p99, against the
extractor's ~74 ms p50 / ~79 ms p99 — a ratio of 0.09x. The rule engine is the
bottleneck, and that is a finding to report to the project, not something this
experiment should pretend to have fixed.

**Item cap.** `MAX_VALUES = MAX_RUNS = 8192`, with uniform-stride selection (see
`ml/features_spec.md`). Drops are counted as both an event and a magnitude via
`failopen.record_dropped`, and form the `beyond_item_cap` evaluation bucket.
Measured flood costs: empty-token 106 ms, alternating-byte 59 ms, 200-parameter
3.6 ms, tiny-pair 82 ms, all within the 150 ms ceiling.

## 4. Success criteria

Arm B is `PROMOTION_ELIGIBLE` only if **all** of the following hold:

| # | Criterion | Threshold |
|---|---|---|
| 1 | ΔRecall, per class | **> 10 percentage points** in at least one class |
| 2 | ΔFP cost | No worse than **+2 percentage points** absolute FP rate |
| 3 | No class regression | No attack class drops more than 2 points vs arm A |
| 4 | Blocked-request audit | Zero confirmed false blocks in the manual audit (§7) |

Criterion 1 is set at 10 points because below that the operational cost of
running a second detection system — new dashboards, new failure modes, new
on-call burden — exceeds the security benefit. Above it, the benefit is
unambiguous. This is a judgement call about operational cost, and it is
recorded here so it can be argued with rather than discovered later.

Outcomes are exactly three:

- **PROMOTION_ELIGIBLE** — all four criteria hold.
- **REJECTED** — any criterion fails outright.
- **INCONCLUSIVE** — the evidence cannot decide (see §6). This is a real
  outcome, not a failure to try, and it is reported as such.

## 5. Statistical pre-registration

Confidence intervals are computed on **clustered** data, because attacks and
benign traffic both contain near-duplicates. A naïve per-request interval on
correlated data is far too narrow, which would make a null result look
conclusive when it is not.

**Clustering rule — the key is the normalised payload.** Two requests are in
the same cluster if they share *either* a normalised payload *or* a path
signature. The payload half of the key is: concatenate every value from the
request's structural layer (JSON leaves, `k=v` pairs, delimiter tokens, in that
precedence), join with `\x00`, then normalise — lowercase, collapse runs of
digits to `#`, collapse whitespace to a single space, strip the query string.
Clustering on payload alone misses the same payload at different paths;
clustering on path alone misses one path serving many payloads. Both are merged
because either alone leaves a trivial duplicate-multiplication attack open.

**Units.** The FP budget is stated in **percentage points of absolute FP rate**
and nowhere else: **±2.0 points**, i.e. a budget of 0.020 in rate terms. 2 points
is 2%, not 2 per 1,000. The per-1,000 figures quoted below are *derived* and
always labelled as such.

**Benign corpus minimum.** n ≥ 2000 benign requests and n ≥ 500 malicious
requests on the test portion.

**Cluster floor, derived from the FP budget.** The benign test portion must also
contain at least **1500 clusters**. The derivation uses the **max-variance**
bound `p(1−p) ≤ 0.25`, not a rare-event plug-in:

```
half-width(k) = 1.96 · √(0.25 / k) = 0.98 / √k      [95%, two-sided]
```

An earlier draft of this section solved for k using `p = 0.01` and reported
"k > 384, half-width ±0.50 at k = 1500". Both figures were wrong in the same
direction: assuming `p = 0.01` presupposes the answer. The FP rate is what is
being measured, and the test must be able to resolve the budget whatever that
rate turns out to be, which means the worst case `p = 0.5`. Under that bound:

| k (clusters) | max-variance half-width | resolves ±2.0-point budget? |
|---|---|---|
| 384 | ±5.00 pts | no |
| 1500 | ±2.53 pts | **no** — wider than the budget itself |
| 2401 | ±2.00 pts | exactly at the budget, still not decisive |
| 9604 | ±1.00 pts | yes |

So k = 1500 is **not** sufficient on its own, and this document previously said
it was. Two things follow, and both are stated rather than glossed:

1. **A ±2-point budget is barely resolvable at this corpus size.** Resolving it
   with the interval half-width comfortably under half the budget needs
   k ≥ 9604 clusters. That is a large synthetic corpus, and it is the honest
   cost of the claim being made.
2. **The floor is therefore 9604 clusters**, derived as `k ≥ 0.98²/0.005²`,
   where 0.005 is half the 2-point budget. If the corpus cannot reach it, the
   result is reported as `INCONCLUSIVE` on criterion 2 — *not* as a pass on the
   grounds that a wide interval "did not exclude" a small ΔFP. Failing to
   exclude a difference is not evidence of absence, and treating it as such is
   the single easiest way for this experiment to promote a model that raises FP.

With n ≥ 2000 requests, 9604 clusters is unreachable, so **the benign minimum
n is raised to 10,000 requests** — otherwise the cluster floor is unsatisfiable
and the rule would silently degrade to reporting underpowered intervals.

**Worst-case cluster size.** All cluster-proportion bounds use the **largest**
cluster size observed in the benign test portion, `m`, as the inflation factor
in the denominator, never the mean. Mean cluster size understates the
dependence: one path serving 200 identical requests dominates a variance
calculation that the mean describes as routine. The effective sample size is
`k_eff = k / m`, so the reported half-width is `0.98 / √(k/m)`.

Per-1,000, derived: at the floor `k = 9604` with worst-case cluster size
`m = 2`, `k_eff = 4802` and the half-width is **±14 per 1,000**. `m = 10`
widens it to **±45 per 1,000**. Both are *wider* than the ±2-point (±20 per
1,000) budget, which is the concrete consequence of duplicate-heavy benign
traffic: the budget cannot be confirmed at `m = 10`, and the manifest records
`m` precisely so this is visible before anyone reads a ΔFP number. Worst-case
cluster size is a property of the corpus, so it is measured and reported, not
assumed.

**ΔFP estimator.** Compare FP rates with a cluster-proportion bound rather than
a per-request proportion, using the worst-case cluster size in the denominator.

- **Both arms non-zero:** exact Clopper–Pearson interval on the cluster
  proportion, widened by `m`. If the intervals overlap the budget, the result
  is `INCONCLUSIVE`, not a pass.
- **Both arms zero:** a count-based interval is degenerate (0/0), so report the
  **exact one-sided Clopper–Pearson upper bound**, `1 − 0.025^(1/k_eff)` at
  97.5%, which for `k_eff` in the low thousands is well approximated by
  **`3 / k_eff`** — the "rule of three". Note this approximation is valid only
  near `p ≈ 0`; at `p = 0.5` the bound is `0.98/√k`, five times wider at
  k = 1500. Both arms being zero is the *best* case for ML and the *worst*
  case for this bound, so the zero-event reading is always the tighter one and
  is stated separately rather than merged into the interval.
- **One arm zero, one not:** not comparable as an interval difference. Report
  the non-zero arm's upper bound against the zero arm's observed 0 and record
  the comparison as directional only.

**Collapsed buckets.** Any comparison bucket with fewer than 200 requests, or
where the trigger rate differs by more than 20 percentage points between arms,
is **collapsed into its parent** before reporting. The alternative — reporting
a 5-request bucket as a 40% rate — manufactures findings from noise.

## 6. Independent confirmation (P1 / M1 / M2)

The primary numbers come from an independent test portion of the corpus,
sealed before training and never used for threshold selection.

- **M1** — trained on the synthetic training split; threshold selected on the
  synthetic *validation* split.
- **M2** — refit on independent data, with its **own** threshold selected on
  its own validation data.

Interpretation is fixed in advance:

| M1 | M2 | Outcome |
|---|---|---|
| Passes | Passes | Confirmed. Proceed to Tier 2 consideration |
| Passes | Fails | **REJECTED.** The result does not survive independent data |
| Fails | Passes | **INCONCLUSIVE.** Suspicious: suggests the synthetic validation split was not representative. Investigate before any retry |
| Fails | Fails | **REJECTED** |

A threshold chosen on the same data the model was fitted to is not a
measurement; that is why M2 gets its own threshold.

**Gate 3.5 is separate and requires explicit approval.** It proposes fetching a
third-party labelled dataset to confirm against data WebSentinel did not
generate. That has not been authorised, and no such download has occurred.

## 6a. Evaluation manifest (sealed before arm C is run)

Arm C may not be evaluated until this manifest exists, is written to disk, and
its SHA-256 is recorded out of band. It fixes every quantity that could
otherwise be chosen after seeing a result:

- Corpus: n per arm per split, benign and malicious counts, **cluster count**,
  and **worst-case cluster size** for each evaluation bucket.
- Extraction: `FEATURE_NAMES` in order, `CHUNK`, `REGION_CHUNK`, `TOP_K`,
  `SCAN_MAX`, `MAX_VALUES`, `MAX_RUNS`, `MIN_RUN`, `MAX_DECODE_DEPTH`,
  `PATH_PRE_DECODED_PASSES`.
- Model: library and version, all hyperparameters, seed, training duration,
  and the threshold with the operating point it was chosen at.
- Environment: Python version, platform, corpus source and its own digest.
- Latency: the §3a ceilings as pre-registered, plus the measured p50/p95/p99
  from the same run.
- Fail-open: every `ml.failopen` counter value at the start and end of the
  evaluation. A non-zero skip count means some requests were never scored, and
  an FP rate computed over silently unscored requests is not an FP rate.

The manifest digest is external to the repository (no `.git` here), so it is
recorded with a timestamp in the experiment log. A missing manifest is a
`INCONCLUSIVE`, never a pass.

## 7. Manual audit

Automated FP rates are the primary signal, not the whole story. Before any
promotion, a random sample of flagged-benign requests is reviewed by a human
and each is labelled benign or malicious.

**The labelling protocol is pre-registered:**

- Sample size and selection method fixed before the sample is drawn
- Labeller blind to which arm produced the flag
- Minimum 7 days for labelling, or the agreed SLA, whichever is longer
- **Unlabelled requests are counted as benign** after the SLA expires, and the
  count is reported alongside the FP rate

That last rule matters. Silently dropping unlabelled requests biases the FP
rate downward, because hard-to-classify requests are exactly the ones that
take longest to label — and those are disproportionately the false positives.

## 8. Deployment tiers

**Tier 1 — shadow (Phase 1, the only tier authorised now).**

ML scores every request, produces no blocking, and its output is recorded
alongside arm A's. Requirements to *stay* in Tier 1 for the whole observation
period:

| Requirement | Threshold |
|---|---|
| Rule parity | Byte-identical rule output with ML in the loop vs without |
| No leakage | Leakage guard passing, run in CI |
| Latency | p99 added latency within the budget in `tests/test_ml_latency.py` |
| Blocking behaviour | Provably unchanged — no code path from ML output to a block |
| Observability | Dashboard showing scored count and per-reason fail-open count |

The single most important number on that dashboard is the **fail-open
counter**. In shadow mode the absence of failures is the normal state, so
"nothing happened" cannot distinguish "ML is working" from "ML has been dead
for a week". A flat fail-open count against a rising scored count is the only
honest evidence ML is alive. Any rise in that counter is a stop condition.

**Accuracy is explicitly NOT an exit criterion for Tier 1.** Shadow mode is for
establishing parity, cost, latency and operational safety — never for tuning.

**Tier 2 — advisory.** ML findings surfaced to operators. Requires Tier 1 to
have completed its full observation period with no harm trip.

**Tier 3 — blocking.** Not in scope. Requires Tier 2 evidence plus a separate
decision. Nothing in this document authorises blocking.

### Stop conditions

Halt shadow mode immediately, and do not retry without a new decision, if any
of these occur:

- ML output reaches any blocking code path
- Rule output changes while ML is enabled
- p99 latency exceeds budget in production
- A confirmed false block of legitimate traffic attributable to ML
- The fail-open counter shows ML silently not scoring

## 9. Reproducibility

No git repository is present in this working copy, so commits cannot be the
seal. Instead:

- A manifest lists **every** file that affects the result: extractor, spec,
  leakage guard, parity test and its golden fixture, corpus builder, dataset
  snapshots, clustering code, training script, evaluation script, and this
  document
- The manifest is hashed with SHA-256 and the hash plus a timestamp are
  recorded **externally** — outside this working copy — before evaluation
- Re-running evaluation must reproduce the manifest hash exactly

The external record matters: a hash stored only beside the files it describes
can be regenerated after the fact, which would make it evidence of nothing.

## 10. Known weaknesses, recorded in advance

Stated now so that finding them later is a confirmation rather than a
disappointment:

- Payload beyond `SCAN_MAX` (64 KiB) is invisible to ML — ~94% of a maximal
  1 MiB body
- A payload beyond `MAX_VALUES` in a parameter flood evades the value layer
- An all-alphanumeric payload spread across more than `TOP_K` parameters
  resembles ordinary data to every ranking heuristic
- XXE is out of primary scope: it is the only detector that reads headers, so
  a header-free feature set cannot reproduce it. Reported separately, never
  folded into ΔRecall
- A structure-only model cannot detect an attack expressed entirely in
  ordinary-looking structure. Some attacks are indistinguishable from benign
  traffic by construction; no amount of modelling fixes that