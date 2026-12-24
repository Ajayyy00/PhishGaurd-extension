# Post-V5 research checkpoint

This branch extends the public source baseline at 7d7d54d with the local Compact experiments and the post-V5 audit. The installed public extension is still the observer. Compact research code is exercised in an offline harness.

## Research progression and architecture

- [Plain versus Compact and Compact V2–V5](../session-handoff/README.md) covers the completed experiments. The original [study records](../session-handoff/study-records/) include unsuccessful operating points, aggregate detection outcomes, resource profiles and manifests.
- [V2](../compact-v2/), [V3](../compact-v3/) and [V4](../compact-v4/) contain the bounded detached-DOM extractors and CPU inference code. V5 reused the V4 extractor and CPU ONNX path. It adds two alternate URL views, selected from the existing encoder and represented by scores and deltas, then uses a 120-tree LightGBM head and separate thresholds for alerts and no-alert decisions. Scores between the thresholds are uncertain.
- [Frozen configurations](frozen-configurations.json) records the exact high and low thresholds, ordered feature schemas, original model paths and published checksums of the locally verified bytes.

## Original and reconstructed evidence

Original evidence is kept under [study-records](../session-handoff/study-records/), keyed by experiment. [The post-V5 report](REPORT.md) and [aggregate evidence](aggregate-evidence/) were produced later from local archived artifacts. They include the artifact audit, 98-miss analysis, dataset audit, development ablations, aggregate ROC and precision–recall curves, cutoff sample-size calculations and runtime replays. The aggregate CSVs contain only curve type, arm, and plotted coordinates.

The original experiments persisted aggregate confusion counts. The later replay regenerated per-row scores and decisions from the saved feature matrices, pinned CPU ONNX encoder, frozen model exports, and original thresholds. Both V5-panel confusion matrices reproduced across 994 historical rows. Reconstructed case ledgers and prediction rows remain outside Git. The 384 KiB parsing-cap test on 33 historical misses is a counterfactual analysis only. It does not modify the V4 extractor used for the study or deployment.

## Reproduction

1. In a local workspace put this checkout at outputs/PhishGaurd-extension. Copy the contents of [earlier workspace-work](../session-handoff/workspace-work/) and [audit workspace-work](workspace-work/) to the workspace's work/ directory. Run scripts from the workspace root.
2. Use Python 3.12 with NumPy 1.26.3, LightGBM 4.6.0, PyArrow 23.0.1, SciPy and tokenizers for the research scripts. The tested CPU inference used ONNX Runtime 1.23.2. Use Node 24, Chrome, and a local Playwright installation. For browser scripts set PG_PLAYWRIGHT to its package path, PG_CHROME to the executable and PG_PYTHON to the experiment interpreter. The original export used PyTorch and Transformers as documented in its source. Do not execute archived page scripts or visit captured URLs.
3. Using the authorized local research bundle, place original assets at the paths in the artifact audit. Verify checksums before running anything. The dataset download scripts record the public [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) revision and pinned shard hashes for environments with dataset-use clearance. The public model recovery manifest identifies upstream URLBERT and GTE-small source revisions and file hashes. Use only matching files obtained from the publisher or an approved custodian. The fitted heads and exported project-specific ONNX graph need an approved project bundle; upstream encoders do not supply those bytes. The existing V2 export source documents how a researcher can recreate an experimental graph, subject to parity verification and separate provenance.
4. With original local inputs in place, run work/post-v5/verify.py, misses.py, replay_v5.py and data_audit.py with the workspace interpreter. For the cap diagnostic, run counterfactual_input.py, then counterfactual.cjs with offline Chrome. summarize.py reads those vectors and the aggregate ablation outputs. ablation.py and strict_dom.py reproduce the historical development-only refits and curves if a reviewer chooses to rerun them. benchmark-v4.cjs and benchmark-v5.cjs exercise the frozen inference harness. These replay utilities expect the existing local workspace layout and write their outputs outside the checkout. The reproduced aggregate confusion counts and manifest pins are the audit checks; resource measurements vary by machine.

## Remaining gates and excluded material

V5's historical evaluation passed coverage and classified-accuracy point targets and passed offline resource targets, with 79.39% recall and 2.22% FPR failing acceptance. The historical development ablation did not meet all quality targets. No independent final evaluation, comparison with Frozen B, or deployment performance claim was completed.

The independent cutoff, evaluation and historical-overlap manifests proposed in [the report](REPORT.md) are absent. The first two require independently verified labels, capture provenance and sufficient fresh disjoint groups. The overlap manifest must document prior training membership and campaign/near-duplicate and pretrained overlap. The checkout cannot establish these from historical PhreshPhish grouping alone.

Excluded publication material includes raw/archived pages, URLs and per-record matrices, reconstructed prediction ledgers and case files, dataset shards, private or sealed material, environments and caches, local credentials, original attachments and generated packages. The fitted model heads and project-specific ONNX artifacts are excluded because redistribution rights for the fitted outputs have not been established. Upstream weight and runtime binaries are referenced by checksums and provenance instead of vendored. The eight missing Frozen B assets and the incomplete original research lock are listed in the [recovery audit](../session-handoff/PhishGuard_Open_Dataset_and_Asset_Recovery.md).

[Checkpoint file inventory](CHECKPOINT-INVENTORY.txt)
