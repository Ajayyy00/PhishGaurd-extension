# Post-V5 investigation — local verified results

## Checkpoint and custody

The authoritative checkout is the local outputs/PhishGaurd-extension repository on research/compact-v5-handoff. All 76 recorded file checksum checks passed. All five experiment feature matrices and captured-row snapshots were present. The 13 used training shards, the available exported heads, the recovered tokenizer, and the ONNX graph matched recorded pins. The feature matrices were inventoried and hashed in this audit. Those newly computed hashes record their current bytes, where an earlier independent pin was unavailable.

Frozen comparisons use these original, diagnostic thresholds:

| Reference | Model path under outputs | Low | High |
|---|---|---:|---:|
| V2 refit | Compact_V3/refit_v2.json | -0.6728800430599001 | 2.3378342516988133 |
| V4 | Compact_V4/v4.json | -1.118148418131597 | 1.862446814831745 |
| V5 checkpoint | Compact_V5/v5.json | 0.1372397562906094 | 1.374319474206507 |

The original per-row prediction ledgers were not emitted by the experiment scripts. They wrote aggregate results.json for the V4 and V5 studies, without corresponding outputs/Compact_V4/predictions.json or outputs/Compact_V5/predictions.json. Recovered ledgers are in work/post-v5/replayed-v4-evaluation.json and work/post-v5/replayed-v5-evaluation.json. They were regenerated from the frozen heads, exact archive feature matrices, and original encoder and thresholds. V4 replay reproduced the 98 shared misses and published confusion totals. Both V5-panel confusion matrices matched across all 994 examples. No models were refit to recover those ledgers.

## The 98 shared misses

| Original V2 refit output | Original V4 output | Phishing groups |
|---|---|---:|
| Uncertain | Uncertain | 64 |
| No alert | No alert | 20 |
| No alert | Uncertain | 8 |
| Uncertain | No alert | 6 |

- **Extraction availability:** zero missing vectors. That does not establish completeness of page evidence. There were 51 without a form, 79 without a detected password input, 62 without the extractor's credential-text flag, and 92 without title-brand mismatch. Ten archived text prefixes had fewer than 25 words. One had an explicit unavailability marker. These are archive evidence flags, not independent label adjudications.
- **Bounded evidence:** 33 were truncated by V4's 128 KiB cap. An offline counterfactual first reproduced the original frozen score independently on all 33, then changed only the diagnostic input cap to 384 KiB, keeping the model and thresholds fixed. Four uncertain cases became alerts, two became no-alert, and 27 retained their states. This establishes an input-bound effect for four misses in the historical replay. It does not establish a larger-cap deployment benefit or its FPR. The executable extractor was unchanged.
- **Margins and ranking:** eight shared misses for V2 refit and 11 for V4 were within 0.5 raw margin units of their alert threshold. The median shortfall was 1.79 and 1.62 raw units respectively. Thresholds explain the observed decision states, but the wider margins and the constrained ranking results make threshold changes alone an insufficient remedy. A raw margin unit is model-specific.
- **Label and campaign limits:** all 98 linked back to the archived publisher-labeled phishing records. No incorrect label was independently confirmed. The archive has date, HTML, source URL, label and target fields, with no row-level independent recheck date, campaign ID or current liveness. Two normalized-text duplicate clusters appeared within the 98; they are review candidates rather than verified campaigns.

## Data audit and admission gate

The V5 enrolled dataset contained 15,827 groups. There were zero exact enrolled-ID matches in V5 cutoff/evaluation versus earlier enrollments and zero cross-role registrable-domain or exact archive-prefix matches within V5. There **were** four repeated normalized text-prefix fingerprints spanning V5 roles, covering 11 rows. This screen normalizes numbers and spacing in bounded text and can capture boilerplate. It flags near-duplicate or template candidates without proving leakage. It cannot establish campaign independence.

V5 fit reused 8,024 exact enrolled IDs from earlier experiments. Its independent claim is limited to the grouping and split described in its plan. The development ablation below is deliberately drawn from historical fit data. The local shards and enrolled snapshots are prior development/evaluation material. Historical model training manifests and the per-row publisher verification and campaign ledger are absent, so historical/pretrained separation, population representativeness and label maturity remain unverified.

## Five-arm matched development ablation

No V4 or V5 evaluation rows were used for this new model/tie-point selection. The historical V5 *fit* records were partitioned by class and seeded group-ID digest. The same 8,795 fit, 2,932 cutoff and 2,932 development-test groups were used across arms. Each cutoff and development-test partition had 1,600 benign and 1,332 phishing groups. The four learned arms used the existing 120-round recipe and balanced class weights. URLBERT-only used the original frozen encoder score. The DOM-only arm omits URL or host comparisons. An additional DOM-context arm including host comparisons is retained in the raw output as a sensitivity check, separate from strict DOM-only.

| Arm | ROC AUC | Average precision | Coverage | Classified accuracy | Full recall | FPR | One-sided 95% FPR upper |
|---|---:|---:|---:|---:|---:|---:|---:|
| Lexical URL only | .920 | .900 | 52.73% | 94.83% | 28.15% | 0.56% | 0.98% |
| Strict DOM only | .935 | .932 | 59.58% | 94.73% | 41.14% | 0.75% | 1.21% |
| URLBERT only | .956 | .948 | 65.01% | 94.44% | 35.66% | 0.44% | 0.82% |
| Compact | .986 | .984 | 83.83% | 95.08% | 59.61% | 0.13% | 0.39% |
| V5 multi-view | .989 | .988 | 86.56% | 95.78% | 65.77% | 0.19% | 0.48% |

No arm qualified for a primary point under the prespecified cutoff rule. Tables show diagnostic cutoffs selected on the development cutoff partition only. Multi-view improved recall over single-view Compact by 6.16 points (paired bootstrap 95% interval +4.31 to +8.12) and still abstained on 13.44%. At a retrospective 1% FPR cap on the development-test ranking, the most liberal attainable multi-view recall was 84.98% and Compact was 80.56%. Those are ranking diagnostics, not candidate operating points. The full ROC and PR curves, score quantiles, states and paired intervals are supplied separately. No candidate simultaneously reached 95% coverage and 90% recall. Multi-view is the leading existing development arm; no replacement model or independent winner has been established.

## Independent expansion and final acceptance

The original V5 cutoff's zero alerts on 94 benign groups have a one-sided exact 95% upper bound of 3.14%. With 3,000 independent benign groups per panel, at most 20 false alerts yield an exact upper bound below 1%. If the true FPR were 0.5%, that rule would pass about 91.8% of the time. This planning calculation assumes independent group representatives and one frozen final evaluation rule. Use a separate cutoff and sealed evaluation panel, with enough positives for the recall interval and documented near-duplicate/campaign/pretraining checks.

Proposed admission paths for the missing inputs, relative to the workspace:

- work/post-v5/independent/cut-manifest.json and work/post-v5/independent/eval-manifest.json: **not present**. Need authorized paired archived content, sufficient independent benign and phishing groups, labels and timestamps, capture provenance, and independent verification. These block cutoff expansion and final head-to-head model evaluation.
- work/post-v5/independent/historical-overlap.json: **not present**. Need historical and pretrained comparison commitments and campaign/grouping evidence, including unresolved exposure. This blocks an independence claim. These are proposed paths for the missing evidence, not purported original archives.

No verified local input supplies this new independent evidence. The cutoff and final acceptance panels therefore have not been expanded, and no final independent rerun, model promotion or download was performed.

V5's archived 994-group checkpoint remains 95.37% coverage, 96.10% classified accuracy, 79.39% recall and 2.22% FPR. Only its coverage and accuracy point targets passed. The offline resource replay returned 200/200 for each of V4 and V5, with zero requests. V5 measured 5.60 ms extraction p95, 19.75 ms warm roundtrip p95, and 86.72 MB sampled worker RSS. The full 15,827-row V5 study extraction p95 was 14.00 ms. These pass the offline 25 ms, 320 ms and 300 MB targets under their observed conditions. The deployed extension and final independent quality targets remain unverified. No architecture or production parameters changed.
