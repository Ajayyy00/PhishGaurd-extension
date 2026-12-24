# Compact V3 exploratory evaluation

V3 improved coverage and detected eight more phishing pages than frozen V2 on the same fresh panel. Refitting V2 with the expanded training panel and balanced weights detected 16 more. Adding V3 features to that same refit added no demonstrated recall benefit. Neither refit found a feasible primary cutoff, so the prespecified maximum-recall diagnostic points are reported.

| Metric | Target | Frozen V2 | Refit V2 | V3 |
|---|---:|---:|---:|---:|
| Explicit coverage | ≥95% | 81.51% | 84.26% | 83.83% |
| Classified accuracy | ≥95% | 95.73% | 95.70% | 95.93% |
| Full phishing recall | ≥90% | 44.59% | 50.00% | 47.30% |
| Full benign FPR | <1% | 0.83% | 0.92% | 0.74% |
| True alerts out of 296 | | 132 | 148 | 140 |
| False alerts out of 1,083 | | 9 | 10 | 8 |

The V3 minus frozen V2 paired 95% interval was +0.73 to +3.92 percentage points for coverage and −1.77 to +7.12 points for recall. The V3 minus refit V2 recall interval was −6.83 to +1.40 points. The marginal V3 FPR interval reached 1.30%, so the observed 0.74% does not establish a population FPR below 1%.

## Recall diagnosis and design

On V2's prior panel, V2 lost 30 phishing alerts the original Compact made and gained 12. Lost cases typically had root paths, no credential form, no title-brand mismatch and limited text. Their median v6 probability was 0.906. This describes a failure pattern without establishing its cause. V3 retained the V2 features and added bounded external-resource identity, link diversity and ratios, sparse-root interactions, topical counts, and stylesheet and navigation indicators. Captured JavaScript stayed inert.

The [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) release was pinned to eca603e0ecd4f698f8d4d226c088659e72681239. All three fresh shards passed their SHA-256 checks. The group audit covered nine shards. Only fresh shards supplied cutoff and evaluation records. Earlier records could enter fit in the fit date window. The 5,786 fit groups contained 4,885 benign and 901 phishing observations, with equal aggregate weight per class for both refits. Cutoffs were selected on 1,817 separate observations using a 0.75% cutoff FPR budget. The held-out panel had 1,379 groups. The fit changes combine additional data and weighting, so their separate effects remain unmeasured. The study remains exploratory because campaign and pretrained-model independence were not established.

## Resource targets

| Metric | Target | V3 |
|---|---:|---:|
| Extraction p95 across all 8,982 rows | ≤25 ms | 27.50 ms |
| Extraction p95 on 200 held-out benchmark rows | ≤25 ms | 9.40 ms |
| Offline browser-to-worker warm p95 | ≤320 ms | 27.77 ms |
| Sampled peak ONNX worker working set | ≤300 MB | 84.39 MB |

All 200 scheduled benchmark responses succeeded. CPU inference p95 was 5.11 ms and worker startup was 834.27 ms. The full extraction run had zero missing reductions and zero network requests. It exceeded the extraction target despite the faster benchmark subset. Browser-to-worker timing used detached Chrome and a persistent local subprocess. Production extension timing remains unmeasured.

Both refits passed native versus portable raw-score parity on the held-out panel within 5e-15. V3 uses the existing V2 CPU ONNX graph. No matched Frozen B comparison was possible. The results support retaining the inference path and using the V2 refit as the recall comparator for future research. V3 misses the coverage, recall and full-sample extraction targets.

## Reproduction

The source archive preserves workspace-relative paths for the experiment scripts and extractor. It omits raw datasets and URLs. The experiment depends on the checked-out PhishGuard source, ONNX graph and recovered tokenizer already present in the workspace. The results JSON contains enrollment, cutoff diagnostics, held-out counts and paired intervals.
