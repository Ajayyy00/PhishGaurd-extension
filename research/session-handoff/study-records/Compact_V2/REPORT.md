# Compact V2 — completed exploratory evaluation

## Result

V2 met the offline resource targets and eliminated missing extractions, but its detection recall declined versus the retrained original Compact. Neither model achieved a feasible primary cutoff. The predeclared diagnostic rule was used on the evaluation set. V2 is therefore not ready for promotion.

| Metric | Target | Retrained original | V2 |
|---|---:|---:|---:|
| Coverage | >=95% | 79.31% | 83.69% |
| Classified accuracy | >=95% | 95.46% | 94.77% |
| Full phishing recall | >=90% | 48.62% | 43.12% |
| Full false positives | <=1% | 0.73% | 0.83% |
| Correct / all | descriptive | 75.71% | 79.31% |
| Missing | descriptive | 6.07% | 0.00% |

The held-out panel contained 1,089 benign and 327 phishing groups. Original yielded 159 true alerts and eight false alerts; V2 yielded 141 true alerts and nine false alerts. V2 coverage improved by 4.38 percentage points (paired 95% interval 2.47–6.29), while recall declined 5.50 points (interval -9.35 to -1.68). V2's FPR point estimate passed; the interval's upper limit was 1.39%, exceeding the target.

## Resource results

| Metric | Target | Result |
|---|---:|---:|
| V2 extraction p95, all enrolled pages | <=25 ms | 15.30 ms |
| Original extraction p95, timed rows | <=25 ms | 41.00 ms |
| V2 extraction p95, 200-row benchmark | <=25 ms | 12.10 ms |
| CPU ONNX inference p95 | descriptive | 7.70 ms |
| Offline browser-to-worker roundtrip p95 | <=320 ms | 36.44 ms |
| Peak standalone worker memory | <=300 MB | 83.80 MB |

All 200 scheduled benchmark responses succeeded, with zero network requests. Startup took 1,091.70 ms. The runtime consisted of an offline detached Chrome parser and a persistent CPU ONNX subprocess; this does not verify deployment as a production extension. Startup is reported separately from warm response time. Memory is sampled process working set including imports, startup and inference; browser process memory is excluded from the worker metric.

## Design and verification

Six PhreshPhish training shards at revision eca603e0ecd4f698f8d4d226c088659e72681239 contributed to the grouping audit. Only shards 003–005 were eligible for the new study; all groups linked to earlier pilot shards 000–002 were excluded. All three newly acquired files matched published SHA-256 pins. The new cohort had 2,335 fit, 1,780 cutoff and 1,416 evaluation representatives, ordered by date as in PLAN.md. Both models used the identical 2,223 complete fit groups and the same locked 120-round LightGBM recipe.

The newly implemented V2 extractor uses bounded 192 KiB detached HTML parsing, domain/brand and credential evidence, cross-site form interactions, lexical features and explicit truncation indicators. It successfully reduced 5,531/5,531 archived rows. The original path failed to yield features on 251 rows. No captured scripts were executed. The experiment remains historical and exploratory; exact/registrable-domain grouping does not establish complete near-duplicate, campaign or pretrained separation. No Frozen B matched comparison was possible.

The new FP32 ONNX graph is 9,861,491 bytes. Five synthetic URL probabilities agreed with the PyTorch eager reference with maximum absolute error 0.000001967. This is a new exported graph; it is not the originally missing Frozen B ONNX file. Portable numerical models matched native scores on the usable evaluation rows within 8e-15.

## Deliverables and next decision

The models, graph, aggregate evidence, runtime profile, protocol and reproducibility sources accompany this report. V2's source is under research/compact-v2 within the workspace repository. The earlier model results remain historical. Retain the optimized extraction and ONNX runtime as engineering improvements. A subsequent model experiment should focus on ranking and recall, with a larger independent positive training panel, targeted credential/brand ablation and a fresh cutoff/evaluation set. Do not promote this fitted V2 as the production detector.

Dataset: https://huggingface.co/datasets/phreshphish/phreshphish
