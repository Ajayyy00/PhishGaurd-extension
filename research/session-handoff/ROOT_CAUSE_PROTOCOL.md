# Root-cause investigation before further architecture work

1. Freeze the V2 refit and V4 classifiers and their original thresholds. Preserve the V4 fast extractor and CPU ONNX runtime as the resource reference.
2. Investigate the 98 historical phishing groups missed by the V2 refit and V4. For each case record evidence for data quality, inactive or incomplete captures, missing evidence, incorrect or uncertain labels, feature limitations, ranking errors and threshold abstention. Mark unresolved cases.
3. Audit historical and pretrained overlap where verifiable, campaign-level leakage, inactive captures, labels, and representativeness. Report exclusions and retained counts.
4. Expand independent benign cutoff and evaluation panels. Prespecify sample sizes, group separation and the interval rule for FPR below 1%. Seal the final holdout until selection is complete.
5. Analyze ROC and precision–recall curves, score distributions, constrained recall and abstention on development data.
6. Compare lexical URL-only, DOM-only, single-view URLBERT-only, Compact and V5 multi-view URL features with identical fit, cutoff and evaluation partitions.
7. Select the simplest empirically supported model and freeze its recipe, model and cutoffs before opening the final evaluation labels.
8. Run the final matched comparison against frozen V2 refit and V4 without holdout tuning.
9. Preserve thresholds for coverage (≥95%), classified accuracy (≥95%), full recall (≥90%), FPR (<1%), extraction p95 (<25 ms), response p95 (≤320 ms) and peak inference worker RSS (≤300 MB). Report offline and deployed measurements according to their actual scope.
10. Report root causes, supporting counts, confidence intervals, unsuccessful experiments, and unresolved limitations.

Proceed to further architecture or feature work only after the evidence identifies the specific deficiency and supports the need for the change.
