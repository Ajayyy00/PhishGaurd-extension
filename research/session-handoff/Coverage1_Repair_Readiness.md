# Coverage 1 Repair — public checkout readiness

Checked commit: 7d7d54d79832a8489aab509218348294f341ca77 (optimize-public).

## Dataset screening

**Primary candidate: PhiShark 2026.** Its advertised 53,591 scan-level observations have paired evidence where available and span April–July 2026. The paper describes 67,502 scans, so the precise release and eligibility counts must be reconciled with the publisher. Access requires academic or nonprofit affiliation, manual review and a signed data-use agreement. The application draft is supplied separately.

Other screened candidates:

- PhreshPhish — large paired URL/HTML corpus, but historical training overlap and independent label-maturity evidence remain unresolved.
- CompPhish — paired URL/HTML; previously used and historical link exclusions leave insufficient clearly independent phishing support.
- PhishVN — newer temporal metadata; its multimodal companion includes too few positive page captures for the registered primary experiment.
- Zenodo Phishing and Legitimate Websites — URL features and screenshots, without the required paired HTML.
- LNU-Phish — paired HTML and URL, but the positive capture period is too short for the registered separated roles.

Sources:
- https://phishark2026dataset.com/
- https://arxiv.org/abs/2608.23199
- https://huggingface.co/datasets/phreshphish/phreshphish
- https://data.mendeley.com/datasets/fmbs4kp9wz/4
- https://www.sciencedirect.com/science/article/pii/S2352340926007420
- https://zenodo.org/records/23477065
- https://lnu-phish.github.io/

No dataset met all enrollment conditions based on the available public evidence.

## Experiment targets

| Metric | Target |
|---|---:|
| Explicit decisions | >=95% |
| Accuracy among decisions | >=95% |
| Full phishing recall | >=90% |
| Full benign false positive rate | <=1% |
| Extraction p95 | <=25 ms |
| Validated response p95 | <=320 ms |
| Peak service working set (if used) | <=300,000,000 bytes |

A model must use the independently enrolled fit/cut/evaluation roles. The registered protocol includes paired uncertainty estimates, group separation and subgroup reporting. A candidate without a feasible cutoff fails the primary screen.

## Integrity finding

Of the 101 paths in the frozen research lock, 50 match SHA-256, 50 are absent and one present dependency differs. The repository's public distribution omits historical evidence and review archives. Full integrity replay is blocked.

The mismatched dependency is research/phase1b/projection.py. Expected SHA-256: e1883154a6d32d30e56af0094af72d65d16138473461561b291db87a9fc50276. Actual SHA-256: 820abea2367a5d3cba73d1f8d70a64877348b7a865dda6bd74b4a3d0341797b9. The mismatch also persisted under line-ending normalization. Obtain the original reviewed source and matching archive rather than updating the lock.

## Missing locked files

Paths are relative to research/coverage1r.

- `../../DATASET_REGISTRY.md`
- `../../FINAL_VOTING_EVALUATION.md`
- `../../HTML_FEATURE_AND_DATA_AUDIT.md`
- `../../PHASE4ADQ3_DATA_AND_MODEL_COMPARISON.md`
- `../../PHASE4AR_AUDIT.md`
- `../../evidence/final_freeze/evaluation.json`
- `../../evidence/final_freeze/lock.json`
- `../../evidence/final_freeze/protocol.json`
- `../../evidence/phase4adq/lock.json`
- `../../evidence/phase4adq/validation-Comp.json`
- `../../evidence/phase4adq/validation-E.json`
- `../../evidence/phase4adq/validation-V.json`
- `../../evidence/phase4adq/validation-W.json`
- `../../evidence/phase4adq2/diagnostic-Comp.json`
- `../../evidence/phase4adq2/diagnostic-E.json`
- `../../evidence/phase4adq2/diagnostic-V.json`
- `../../evidence/phase4adq2/diagnostic-W.json`
- `../../evidence/phase4adq2/eligibility.json`
- `../../evidence/phase4adq2/grouping.json`
- `../../evidence/phase4adq2/inventory.json`
- `../../evidence/phase4adq2/lock.json`
- `../../evidence/phase4adq2/protocol.json`
- `../../evidence/phase4adq2/results-Comp.json`
- `../../evidence/phase4adq2/results-E.json`
- `../../evidence/phase4adq2/results-V.json`
- `../../evidence/phase4adq2/results-W.json`
- `../../evidence/phase4adq2/selection.json`
- `../../evidence/voting/evaluation.json`
- `../../evidence/voting/protocol.json`
- `../../evidence/voting/selection.json`
- `../../research/deployment1/MODEL_DEPLOYMENT_RIGHTS.md`
- `../../research/deployment1/benchmarks/build.json`
- `../../research/deployment1/build.cjs`
- `../../research/deployment1/extension/scope.js`
- `../../research/final_freeze/freeze.py`
- `../../research/phase4adq/metrics_dq.py`
- `../../research/phase4adq/model_dq.py`
- `../../research/phase4adq/prepare.py`
- `../../research/phase4adq/semantic.py`
- `../../research/phase4adq2/fusion2.py`
- `../../research/phase5g/schema.json`
- `../../research/voting/vote.py`
- `../coverage1/diagnostics.json`
- `../coverage1/historical.csv`
- `../coverage1/summary.json`
- `attempt1.log`
- `attempt2.log`
- `browser1.log`
- `initial-node.log`
- `reproduce.log`

## Public verification results

| Suite | Passed | Total | Status |
|---|---:|---:|---|
| Coverage 1 Repair Node tests | 12 | 12 | Passed |
| Original Coverage 1 Python tests | 14 | 16 | Historical aggregate and inventory files missing |
| Coverage 1 Repair Python tests | 9 | 11 | Two integrity-dependent tests need original review archive |
| Local extension build and startup tests | 10 | 10 | Passed; 18-file build hash verified |

An isolated workspace Python environment was created with LightGBM 4.6.0, NumPy 1.26.3 and cryptography 46.0.7. Python 3.12.10 was available locally, while the previously reviewed environment used Python 3.11. The import isolation test passed after installation.

## Required inputs for genuine training

1. Signed PhiShark access agreement and metadata; verify the release and confirm the registered minimum per class and time window.
2. Original review archive containing the missing locked files and exact pinned projector source.
3. Approved Frozen B model and preprocessing assets (C1, URLBERT v6/v4, GTE-small, F-tree and DQ2), including model lineage and isolated v6 material needed for Compact.
4. Independent custodian verification key, signed role inventories and atomic one-use evaluation release integration.

Once these inputs are available, the registered sequence is integrity verification, metadata enrollment, inert feature reduction and parity, fixed paired model fits, cutoff selection, a single matched evaluation against Frozen B, and resource profiling.

No model was fitted and no new efficacy or performance result was measured. The working tree remains clean.
