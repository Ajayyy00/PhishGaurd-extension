# Coverage 1 repair | Decision and evidence

**Public repair passed. Genuine training and evaluation remain blocked.** Keep frozen B. Seven releases were screened using public information. None established all conditions for 12,000 independent, dated, rights-cleared URL and page groups. The best next action is a metadata and rights inquiry for the [PhiShark 2026 release](https://phishark2026dataset.com/). Its 53,591 scans differ from the [paper's 67,502](https://arxiv.org/abs/2608.23199). Resolve this before budgeting actual files. See the [comparison and single conditional request](SOURCES.md) for source-specific permissions, counts, windows and stop rules. No acquisition or publisher contact occurred.

## Independent findings

| Original behavior reproduced | Corrected behavior under research/coverage1r |
|---|---|
| Missing source revision and label dates passed with 12,000 synthetic metadata records. | Closed record schema, source commitments, purpose and base lineage, dated independent recheck at least 30 days after labeling, 30 intervening days and 2,000 groups per class per role. Shared domain, tenant, redirect, campaign, template, exact or near-cluster IDs reject enrollment. |
| 4,000 unrelated synthetic records with arbitrary operating-point hashes passed point and interval screens. | Custodian-signed role inventories, exact ID and input joins, signed scores, recomputed B and a separately signed cutoff freeze. Positive and negative tests use disposable test keys. Mismatched labels, inputs, scores, model bytes or cuts fail. |
| Original code lock omitted review.py. | New [lock](lock.json) pins 101 files, including both reviewers, frozen dependencies, implementation and reports' calculation code. Review-code corruption rejected. |
| Node 24.24.0 exited successfully while the old parser rejected default and spec output. | Explicit TAP, process exit, complete plan and no skipped tests. Passed on 22.14.0 and 24.24.0. |

See [reproduction](reproduce.log), [contract](CONTRACT.md), [tests](final.log) and [offline screens](../../screenshot/Coverage1Repair_20261223-092243/index.html). These fabricated accounting rows are solely negative controls. They say nothing about detector quality. The 16 original Python tests and aggregate/inventory replay passed, along with 11 repair Python tests and 12 Node tests on each runtime (7 carried forward and 5 additional). We retained both development failures. A case-insensitive scan mistook function declarations for dynamic code generation. The initial TAP parser treated the zero skipped count as a skip directive. Corrected checks preserve the original expectations. One editing command also failed parsing before any write.

## Readiness

* **Compact** uses one frozen v6 logit plus 34 filtered context fields and seven lexical fields. The two-head training interface runs only with a signed complete fit panel, separately approved base-score provenance and a real one-use custody ledger. Requires isolated v6 preprocessing, encoder, head and runtime. No C1, v4, GTE, existing F-tree or DQ2 feature.
* **Plain** uses the same reduced 41 inputs with no v6. Its private fit step receives a 41-column matrix. LightGBM import isolation passed. The standalone JS file has zero imports or network/storage APIs and excludes neural and historical classifier code. It needs only the approved numeric tree, signed-point digest from the authenticated owner and the reduced projector output. The registered matched study still requires v6 for the other fit and B for comparison. A separately authorized plain-only study would not inherit those model requirements or establish the primary claim.
* **F-select** is exploratory. The isolated numerical export contract requires 240 trees in positional order, two logits, presence, 35 context values and 384 float32 semantic values. No missing-text substitution. Real F-tree export, tokenizers and GTE parity require clearance.
* **Implementation boundary.** The [in-memory interfaces](training.py) cover fixed training, native serialization and reload, isolated numerical export, raw parity within 0.00001 and exact inclusive decisions, frozen cutoff selection and signed evaluation. Only arithmetic fixtures and generated metadata were exercised. No learned tree was trained, loaded or serialized. Real model compatibility, native round-trip, real page reduction and upstream score generation remain unverified. Provider-specific ingestion, independently verified grouping and authorization integration still require the actual schema, trusted key and custody system. The operator must verify the external pin before import. No signing authority, private material or installation is included.

## Chrome and acceptance

Headed Chrome for Testing 134.0.6998.165 ran on one owned offline fixture. All 41 reduced inputs matched Python. Three arithmetic branches and missing-input handling passed with zero page requests. [Browser log](browser1.log) shows summed RSS of six Chrome processes, 334,409,728 bytes before and 349,147,136 after extraction and arithmetic. Shared pages can be counted repeatedly. These two snapshots cannot isolate model overhead or establish a peak. No backend ran. Screenshots are offline evidence views, not live classifications.

All candidate quality goals remain **unmeasured** (coverage and classified accuracy each ≥95%, full phishing recall ≥90%, full benign FPR ≤1%). The paired 10,000-draw screen, 100-per-class subgroup support and original stopping rules remain intact. Extraction p95 ≤25 ms and validated p95 ≤320 ms remain **unmeasured**, with no credit for missing responses. The 300,000,000-byte service ceiling applies only to arms using a service. No claimed speedup, accuracy gain, deployment readiness or model removal.

## Reproduce locally

From research/coverage1r use the dedicated Python 3.11 environment with the versions in lock.json, psutil 5.9.6 and Node 22 or 24 on PATH. The verification checks the original and repair trees. Do not regenerate the lock to resolve a discrepancy.

~~~powershell
$py = 'python'
& $py -B verify.py node (Get-Command node -All)[1].Source
& $py -B reproduce.py (Get-Command node -All)[1].Source
node browser.cjs $py
~~~

The first command also works with one Node by omitting the final expression. Browser reproduction additionally requires the original local public observer build, installed Playwright and Chrome path in browser.cjs. No generated build is distributed. The repair extends parent 2b3591e3fe8a70868126413ad42dd1a8b60e5408 only. No old grant, training dataset, holdout, production edit, push or promotion.
