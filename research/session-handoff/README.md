# PhishGuard research handoff

This branch starts at optimize-public commit 7d7d54d79832a8489aab509218348294f341ca77. It records the work completed in the local research session.

## What is here

- Coverage 1 Repair readiness check, PhiShark academic-access draft and the asset recovery audit.
- Four recovered research references at their original paths, checked against the original lock.
- The Compact V2, V3 and V4 extractors, test fixtures and CPU ONNX runtime source. V5 reuses the V4 extractor and runtime.
- The Plain versus Compact pilot and Compact V2–V5 experiment scripts, plans, aggregate findings, runtime measurements and artifact hashes.
- A root-cause and ablation protocol for the next investigation.

Raw datasets, captured pages, per-record features and predictions, pretrained weights, fitted models, ONNX graphs, runtime binaries and virtual environments are local artifacts. Their hashes are in the study records where available. Historical Frozen B recovery remains incomplete. The branch contains research experiments and preserves the public extension entry points.

## Reproduction layout

The original scripts are retained under workspace-work. To use them, copy that directory's contents into work/ in the parent Codex workspace, alongside outputs/. The scripts expect this checkout at outputs/PhishGaurd-extension and model and experiment assets under the output directories shown in study-records. They use the recorded local Python, Chrome and Playwright tooling. Several scripts depend on previous runs or their pinned artifacts. Dataset download scripts target specific PhreshPhish revisions and do not require visiting captured URLs.

## Research status

V5 is the latest completed experiment. Its 79.39% phishing recall, 95.37% coverage and 2.22% FPR describe the exploratory held-out panel. The V4 extractor and CPU ONNX path met their offline resource budgets. No candidate met the full detection targets. Further architecture and feature work is paused pending the root-cause and ablation investigation.
