# Compact V5 exploratory evaluation

V5 improved held-out recall and coverage but increased false alerts. It met the coverage, classified accuracy and offline resource point targets. It missed full recall and benign FPR. No candidate qualified for a primary cutoff on the cutoff set. The reported operating point was selected by the predeclared maximum-recall diagnostic rule.

| Metric | Target | Frozen V4 | V5 |
|---|---:|---:|---:|
| Explicit decision coverage | ≥95% | 84.41% | 95.37% |
| Accuracy among decisions | ≥95% | 96.42% | 96.10% |
| Full phishing recall | ≥90% | 57.46% | 79.39% |
| Full benign FPR | <1% | 1.44% | 2.22% |

V5 detected 181/228 phishing groups versus 131/228 for V4. It raised 17/766 benign alerts versus 11/766. The paired gain was 21.93 percentage points in recall (95% interval +16.30 to +27.75) and 10.97 points in coverage (+8.95 to +13.08). FPR increased by 0.78 points (+0.13 to +1.56). The absolute V5 FPR interval was 1.20% to 3.31%. V5 needs 25 more true alerts and at least 10 fewer benign alerts on a panel of this size to reach both targets. The marginal coverage and accuracy intervals also extended below their thresholds.

## Recall diagnosis and training

V4 gained 13 alerts and lost 13 relative to the V2 refit on V4's earlier panel. The 98 phishing pages missed by both had median v6 probability 0.658, versus 0.984 for the 86 both caught. This was an association, not a causal attribution. V5 retained V4's extractor and evaluated original, HTTPS-normalized and HTTPS host-only URL scores using the same ONNX graph. It added normalized and host scores plus scheme and path deltas as four tree inputs.

Both fresh [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) shards (012–013) matched the release hashes. Grouping included earlier shards, whose rows could contribute only to fit. The fit panel had 8,000 benign and 6,659 phishing groups, the cutoff panel 94 benign and 80 phishing, and the held-out panel 766 benign and 228 phishing. The chosen unweighted-within-class URL-view recipe had cutoff recall of 86.25% versus 56.25% for the V4-feature refit and 81.25% for weighted URL views. Each recorded zero cutoff false positives under the 0.5% budget. With only 94 benign groups, even zero alerts is insufficient to confirm FPR below 1%. Only the chosen recipe and frozen V4 were scored on the holdout. The held-out threshold remains unchanged. The expanded fit panel and new URL features both changed, so the holdout improvement cannot be assigned wholly to the feature change. This is an exploratory archival result with unresolved campaign and pretrained overlap.

## Resource verification

| Metric | Target | Observed |
|---|---:|---:|
| Extraction p95, all 15,827 observations | <25 ms | 14.00 ms |
| Offline Chrome-to-ONNX worker p95 | ≤320 ms | 40.61 ms |
| Sampled peak worker RSS | ≤300 MB | 87.25 MB |

The offline benchmark returned all 200 scheduled responses with zero network requests. CPU inference p95 was 12.11 ms and startup was 1,192.96 ms. The resource path uses detached Chrome and the persistent CPU worker, not the installed extension. Extraction on the full cohort returned every row. The reloaded native head and portable tree produced identical decisions and differed by at most 5.33e-15 in raw score.
