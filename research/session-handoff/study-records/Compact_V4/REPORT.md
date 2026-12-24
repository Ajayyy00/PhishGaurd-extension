# Compact V4 evaluation

The selected hard-negative refit reduced false alerts from 13 to 9 on 739 benign groups. Both models caught 99 of 210 phishing groups. V4 reduced false alerts relative to the frozen V2 refit, but missed the absolute FPR, recall and coverage targets. Its three resource measurements passed.

| Measure | Target | Frozen V2 refit | V4 |
|---|---:|---:|---:|
| Explicit coverage | ≥95% | 84.40% | 83.77% |
| Accuracy among decisions | ≥95% | 94.88% | 95.60% |
| Full phishing recall | ≥90% | 47.14% | 47.14% |
| Full benign FPR | <1% | 1.76% | 1.22% |
| Extraction p95, 9,198 rows | <25 ms | — | 10.50 ms |
| Offline browser-to-worker p95 | ≤320 ms | — | 28.13 ms |
| Sampled peak worker RSS | ≤300 MB | — | 86.10 MB |

The V4 minus baseline FPR change was −0.54 percentage points (paired 95% interval −1.10 to −0.13). V4's marginal FPR interval was 0.53% to 2.06%. The paired recall change interval was −4.74 to +4.81 points. V4 issued 795 decisions versus 801 for baseline and both made 760 correct decisions. No promotion is supported.

The study used two checksum-verified fresh [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) shards (010–011), grouped against prior archive shards. The final populations were 7,103 fit, 1,146 cutoff, and 949 evaluation representatives. The fit classes were 6,000 benign and 1,103 phishing. Previous records could contribute only to fit. The frozen V2 refit used its original cutoff and 192 KiB feature extractor on the same 949 holdout rows. This is an exploratory archive experiment with unresolved campaign and pretrained-model overlap.

None of the three fixed weighting recipes found a feasible primary operating point. The cutoff-only diagnostic screen selected hard-benign weighting, with 59.53% cutoff recall and 2/343 false positives (0.58%). The held-out set was used only after that selection. Native model reload matched the portable scores to within 8e-15 and produced identical decisions.

V4 bounded parsing to 128 KiB and 4,500 nodes, cached repeated target lookups, and added ten structural signals. It extracted all 9,198 pages with zero network requests. The 200-row Chrome-to-local ONNX benchmark returned all scheduled responses with zero network requests. It measured 9.40 ms extraction p95, 6.70 ms CPU inference p95 and 955.28 ms worker startup. The warm latency and sampled memory numbers describe the offline harness, not installed production behavior.

The extractor and CPU ONNX path are usable for further research. The detection result calls for better ranking on new phishing groups, with the original operating point and this holdout retained for audit.
