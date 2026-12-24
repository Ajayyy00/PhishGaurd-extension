# PhishGuard open-data Plain versus Compact exploratory evaluation

**Result:** Both 120-tree LightGBM candidates trained successfully and their portable classifier files passed numerical checks. Compact provided better decision coverage than Plain in the matched evaluation. Neither candidate qualified for the original primary operating point or met all project targets. Frozen B could not be scored on these examples because its project-trained assets remain unavailable.

## Data and experiment

The experiment used the official [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) training release, pinned to revision eca603e0ecd4f698f8d4d226c088659e72681239. The three downloaded parquet shards matched the publisher's SHA-256 metadata. The official test split remained unused. This source contributed to historical project development; the study cannot establish independence from historical or pretrained training inputs.

Date and class counts showed that the original proposed cutoff interval had no benign observations in the acquired shards. The exploratory windows were revised before extraction and scoring, retaining a one-month gap between each role. The final role enrollment was:

| Role | Date range | Benign | Phishing | Total | Extractable |
|---|---|---:|---:|---:|---:|
| Fit | July–August 2024 | 1,315 | 264 | 1,579 | 1,496 |
| Cutoff selection | October 2024–June 2025 | 366 | 970 | 1,336 | 1,289 |
| Evaluation | August 2025–8 September 2025 | 789 | 248 | 1,037 | 975 |
| Total | | 2,470 | 1,482 | 3,952 | 3,760 |

Domain (public suffix registrable group), exact HTML SHA-256 and projected URL identity contributed to transitive groups. Cross-role or conflicting-label groups were removed. One deterministic representative was selected per group. Near-template and campaign-independent evidence, independently matured labels and historical clearance are unresolved, and these sample sizes are smaller than the registered confirmation floors.

Chrome 159 extracted the exact ordered 35 context and 25 lexical features from detached, inert archived HTML using the original topic-filtered observer, whose hash matched the recorded lock. The browser was offline and recorded zero network attempts. The experiment used no live-site visits or active page scripts. This detached-DOM representation is an exploratory approximation of active rendered pages.

Plain used the existing 41-column reducer. Compact added the log-odds of the pinned public URLBERT v6 phishing head probability, for 42 columns. The encoder and head were rebuilt locally from their verified upstream weights with the published architecture, and the tokenizer agreed with the project BPE implementation on six synthetic URLs. Numerical parity with the missing original v6 ONNX graph remains unverified.

Both candidates used the original fixed LightGBM 4.6.0 recipe and 120 rounds on the same usable fit observations. Operating points were selected exclusively on the cutoff panel. Neither had a primary point meeting the required accuracy, recall and FPR simultaneously, so the original maximum-recall diagnostic rule was used for the following evaluation. Cutoffs were not adjusted after evaluation.

## Detection on the 1,037-group evaluation panel

| Metric | Target | Plain | Compact |
|---|---:|---:|---:|
| Explicit decision coverage | >=95% | 65.38% | 75.80% |
| Accuracy among explicit decisions | >=95% | 93.36% | 94.15% |
| Full phishing recall | >=90% | 35.89% | 39.52% |
| Full benign false positive rate | <=1% | 1.14% | 0.51% |
| Correct among all enrolled observations | Descriptive | 61.04% | 71.36% |
| Unavailable rate | Descriptive | 5.98% | 5.98% |

| State | Plain benign | Plain phishing | Compact benign | Compact phishing |
|---|---:|---:|---:|---:|
| Suspected phishing | 9 | 89 | 4 | 98 |
| No alert | 544 | 36 | 642 | 42 |
| Uncertain | 178 | 119 | 85 | 104 |
| Unavailable | 58 | 4 | 58 | 4 |

Compact improved coverage by 10.41 percentage points (paired 95% bootstrap interval 7.71 to 13.21), recall by 3.63 points (interval -2.82 to 10.00), and reduced the FPR by 0.63 points (interval -1.39 to 0.12). The observed Compact FPR was below 1%, but the upper marginal bootstrap limit was approximately 1.03%, with only four false alerts. The recall improvement remains statistically uncertain in this sample.

Coverage cannot exceed 94.02% on this panel even with ideal classification of all extracted evidence, because 62 evaluations were unavailable. The gap to 90% recall is much larger and also requires improved ranking. Compact would need 224 true alerts to reach 90% on this panel; it produced 98.

Historical Frozen B figures from the existing research were 58.76% coverage, 97.98% classified accuracy, 52.19% full phishing recall and 0.68% FPR on Phish360 E, a different cohort. No paired conclusions against Frozen B follow from those figures.

## Resource measurements and target verdicts

| Resource metric | Target | Observed |
|---|---:|---|
| Archived feature extraction p95 | <=25 ms | 52.0 ms across all 3,952 rows (failed) |
| Plain offline Chrome extraction + portable score p95 | <=320 ms | 50.2 ms for 188 successful observations of 200; 12 unavailable |
| Compact standalone encoder + score p95 | <=320 ms | 35.58 ms for 188 successful observations of 200; 12 unavailable |
| Compact offline Python process sampled peak RSS | <=300 MB for a service | 4,416.83 MB; exceeds the target if used as a service |
| Plain service memory | <=300 MB when applicable | No service used |

The standalone Compact benchmark used the local CUDA runtime (GPU reserved-memory peak 29,360,128 bytes). The process RSS includes its Python and PyTorch runtime. Initial model setup was 5,884 ms in the standalone benchmark and the maximum first or subsequent scoring time was 3,280 ms. This Python path is unsuitable for the memory target.

The timing results are offline microbenchmarks. Full validated extension/worker or companion roundtrip latency and deployed memory remain unmeasured, and missing responses prevent credit for the complete scheduled panel. Plain's measured Chrome evaluation roundtrip p95 was 182.0 ms including communication and the 12 unavailable measurements. Its portable model size is 77,274 bytes. Compact's portable tree is 74,118 bytes excluding the neural encoder and its runtime. No latency or memory deployment claim follows from package size.

## Export and reproducibility

- Plain native/portable Python–JavaScript parity passed on all 975 usable evaluation observations (maximum raw-score difference 0.0, exact states).
- Compact native/portable Python–JavaScript parity passed on a 188-observation standalone benchmark (maximum raw-score difference 0.0, exact states).
- On Windows, the first native model save expanded LF to CRLF, invalidating LightGBM tree offsets. Files were corrected to the original LF bytes, without changing trained model values. Both native files then reloaded and passed their checks. The source script now writes exact UTF-8 bytes.
- The fitted models, raw aggregate results, cutoff diagnostics, model manifest, protocol and reproduction scripts are included in this directory. The compressed source contains no captured HTML, URL records or raw labels.
- To reproduce, use the same workspace structure: unpack open-data scripts into work/open-data, place open-data-download.py in work, use the earlier workspace venv, download pinned shards, then run enrollment, extraction, training and the separate parity/profile checks. The Chrome harness requires the bundled Playwright package path provided by PG_PLAYWRIGHT. These scripts are research utilities, with the local Chrome and dependency locations used during this experiment.

## Frozen B recovery

Refreshed all five remote branches and searched the repository owner's public repositories for a separate PhishGuard source. The available branches are unchanged. Previously verified recovery remains 11 of 19 public model/runtime pins and 54 of 101 original research lock paths. The eight missing assets are C1, DQ2, F-tree, coef.bin, idf.bin, rules.json, v4.onnx and v6.onnx. No additional exact model asset was located.

## Decision and next development work

Keep the current public observer and retain Frozen B's historical reference. Compact is the stronger exploratory candidate on coverage, but its recall, conditional accuracy, extraction latency and offline Python memory do not satisfy the project requirements. No promotion is supported.

Prioritize collecting a larger, more balanced and independently dated corpus; capture the extraction failure causes and improve supported reduction coverage before fitting again; evaluate improved page signals for credential collection and domain/brand mismatch; and implement an independently verified lightweight neural inference path so Compact can be profiled without loading PyTorch into a resident backend. Any new training and feature experiment needs a fresh cutoff and evaluation panel.
