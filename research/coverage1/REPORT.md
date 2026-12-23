# Coverage 1 · how much more can PhishGuard decide?

**Public replay and implementation passed. New efficacy and resource comparisons are blocked.** There is no defensible count of additional websites the new candidates can reliably classify. Keep frozen B. Do not remove a classifier or deploy a new cutoff on this evidence.

## What the old decisions tell us

The public [freeze](../../evidence/final_freeze/evaluation.json) and [voting ledger](../../evidence/voting/evaluation.json) agree on the ordered E digest and the same 2,786 historical Phish360 groups (1,464 benign and 1,322 phishing). These are previously examined development groups. We used the voting experiment's names throughout. An older optimization report called selective B “A” and standalone v6 “B-v6”.

| E policy or proposed change | Decided | Coverage | Accuracy when decided | Correct / all | Full phishing recall | False alerts / 1,464 | Full FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| B frozen reference | 1,637 | 58.76% | 97.98% | 57.57% | 52.19% | 10 | 0.68% |
| A binary DQ2 | 2,786 | 100% | 81.48% | 81.48% | 76.78% | 209 | 14.28% |
| C majority | 2,783 | 99.89% | 81.64% | 81.55% | 75.87% | 192 | 13.11% |
| D majority 0.25× | 2,500 | 89.73% | 87.32% | 78.36% | 72.62% | 169 | 11.54% |
| F-tree binary | 2,786 | 100% | 90.52% | 90.52% | 82.15% | 28 | 1.91% |
| v6 binary | 2,786 | 100% | 76.81% | 76.81% | 51.29% | 2 | 0.14% |
| F-select | Blocked | — | — | — | — | — | — |
| Compact versus B | Blocked | — | — | — | — | — | — |
| Compact without v6 | Blocked | — | — | — | — | — | — |

B withheld 706 decisions for disagreement, 440 for margin and three for missing evidence. It classified 924/1,464 benign and 713/1,322 phishing groups. Classified benign FPR was 10/924 = 1.08%. The published exact 95% interval for full benign FPR was 0.33–1.25%, assuming independent representatives. The point estimate alone cannot substantiate ≤1%.

Removing only the margin condition can reach at most (1,298 + 779) / 2,786 = **74.55%**. Reaching 95% needs 2,647 decisions, or 1,010 more than B and 570 beyond this ceiling. Meeting 90% full recall needs at least 1,190 true alerts, 500 above B. At 1% full FPR only 14 benign alerts fit, leaving four additional if all ten persist. No historical control meets every target.

| Previously unresolved under B | Correct additions | Wrong additions | Extra TP / FP | Coverage gain | Correct/all gain |
|---|---:|---:|---:|---:|---:|
| A | 666 | 483 | 325 / 199 | 41.24 pp | 23.91 pp |
| C | 668 | 478 | 313 / 182 | 41.13 pp | 23.98 pp |
| D | 579 | 284 | 270 / 159 | 30.98 pp | 20.78 pp |

The recorded transitions show no prior B decisions dropped or flipped. C and D kept three unavailable groups. Shared evidence gating, C's missing counts and the [E diagnostic](../../evidence/phase4adq2/diagnostic-E.json) locate those three in the benign class. B therefore has 537 benign and 609 phishing valid abstentions. Historical unsupported counts were not separately encoded. Blank values in [historical.csv](historical.csv) mean unavailable statistics. No per-group observations were reconstructed.

## Which signals differ?

Unique flags are direct cross-checks of the recorded joint table against C1 and F-tree TP/FP totals. The final columns show **fixed recall / retrospective recall ceiling at ≤1% FPR**, in percent. The latter is the stored rank.r1, based on complete ties among finite scores. A rank ceiling is not the chosen threshold or a candidate result.

| Cohort | Benign / phishing | F only TP / FP | C1 only TP / FP | C1 | F-tree | v6 | A |
|---|---:|---:|---:|---:|---:|---:|---:|
| E | 1464 / 1322 | 323 / 12 | 71 / 271 | 63.09 / 22.62 | 82.15 / 72.69 | 51.29 / 74.81 | 76.78 / 52.19 |
| V | 2859 / 1015 | 171 / 16 | 228 / 15 | 61.67 / 68.57 | 56.06 / 63.94 | 18.92 / 25.62 | 73.10 / 78.52 |
| W | 1108 / 428 | 85 / 11 | 86 / 7 | 60.51 / 67.06 | 60.28 / 60.05 | 29.44 / 48.60 | 76.17 / 76.17 |
| Comp | 5613 / 461 | 128 / 91 | 39 / 291 | 47.29 / 26.03 | 66.59 / 50.33 | 25.16 / 32.97 | 64.86 / 33.62 |

F-tree wins the unique-detection comparison on E and Comp. C1 wins on V and narrowly on W with fewer unique false alerts. E gives a concrete warning against expecting F-select to meet the targets there. Its high cutoff alone determines phishing flags, so the recorded 72.69% ceiling cannot reach 90% recall under the 1% cap on that score population. Its low cutoff can only change which remaining groups get no alert. Monotone rescaling cannot improve the ranking.

The [existing perturbations](diagnostics.json) also show why deletion claims would be premature. The availability bit alone had zero recorded margin difference across all four cohorts. It is a candidate for inspection, not permission to discard availability checks. The historical embedding perturbation reduced E TP from 1,086 to 997 and V TP from 569 to 404. The context perturbation raised Comp FP from 127 to 756. These were old masked-input diagnostics. No inputs were zeroed here and no removed-feature refit was tested.

## Implementation and measurement boundary

* [Protocol](PROTOCOL.md) and [machine lock](lock.json) precede any new outcomes. No new outcomes were observed. The [Python adapter](adapter.py) refuses all protected use. The two fit recipes, numeric export, [scorer](scorer.mjs), [cutoff search](metrics.py), [controls](controls.py) and [paired reporting](review.py) operate on bounded input contracts. All three scorers share source but have disjoint required input schemas. The synthetic tree checks exercise arithmetic only. No learned model, tokenizer or backend loads in the numerical module. Its cache assumes a new revision for every meaningful change and independent instances per model.
* The actual [browser source](../phase4e/features.mjs) computes 422 F features, then clips standardized C1 and F margins to ±8 for DQ2. B uses three inclusive votes and abstains below its class-specific tree distance. Context and URL schemas match [the pinned layout](schema.json). The candidate uses 42 columns with v6 or 41 without. A separate authorized v6 tokenizer and merge table must replace reliance on shared rules containing other models. A separate verified 240-tree export with its ordered input map is needed for F-select. No shared model file was opened.
* Offline headed Chrome 134.0.6998.165 made zero network requests. On the same inert form the static parse and initial render matched all 35 context values but detached HTML lacked visible evidence. The topic filter changed text_chars, identity_words and identity_absent_from_host. A dynamic OTP/card update changed five values. Nine reduced vectors matched Python exactly. Two sets of four transport twins matched within each path for the plain representation only. The browser supplied the raw counts to both scoring paths. This tests serialization and transformations, not independent parsing, v6 invariance, classification or actual activation.
* Public [inventory](../../evidence/phase4adq2/eligibility.json) records membership digests, [role metadata](../../evidence/phase4adq/roles.json) places PhreshPhish V in 20–31 August and W in 4–8 September 2025. E is Phish360, Comp is CompPhish. No common verified per-row capture calendar, authorized paired scores, full labels, cluster IDs or independent rendered-topic enrollment was established. [The evaluator](../phase4adq2/evaluate2.py) expects private score archives. E's DQ2 tree matches the later freeze by model and cutoff hashes even though the earlier DQ2 selection preferred linear. The [earlier inventory](../../evidence/phase4adq2/inventory.json) lists label, score, day, domain, tenant and template fields in restricted derivatives. HTML was a digest. The older saved score arrays listed C1, F-tree, v4, v6 and labels, with no direct DQ2 column. Their status and retention cannot be inferred from metadata. [Grouping](../../evidence/phase4adq2/grouping.json) reports cross-role links and missing sketches including 302 V and 119 W. Missing sketches leave similarity unknown. V also overlaps old threshold development. No pooling, retrospective retuning, risk curve, new confidence interval or candidate accuracy claim is justified.
* [Deployment 1](../deployment1/FINAL_DEPLOYMENT_REPORT.md) used doubles. Its previous reference separately had 18 genuine matches, 1,161.40 MB peak and 1,581 ms validated p95. The ONNX comparison remains pending. No real model profiling occurred here. Browser resource and companion counters require a future authorized harness. [Profile helpers](profile.mjs) aggregate supplied telemetry only. No estimate of RAM saved follows from removing a file.

## Verification and reproduction

The original build inventory check passed. Deployment 1 passed ten Node and 29 Python tests. Coverage 1 includes 16 Python and seven Node tests. Both initial test failures are preserved in the ZIP. The Python expectation counted only one class of correctly resolved abstentions. The JavaScript source check matched the word fetch in a comment. The corrected tests assert both class transitions and check the exact comment separately before scanning executable text. The scoring lock was unchanged. A preliminary shell search also hit an invalid PowerShell brace expression and optional filename globs missed diagnostics2.py and the DQ2 protocol JSON. Both were corrected by explicit paths. The initial archive scan refused its own regular-expression text before creating a ZIP. It now checks actual PEM private key headers. A second preflight rejected the public profiling helper as a browser profile. Only the reviewed source path research/coverage1/profile.mjs is excepted.

From research/coverage1, use the existing isolated interpreter or a Python 3.11 environment with NumPy and Node 22. Run the following in the checkout or extracted ZIP.

~~~powershell
$py='python'
& $py -B replay.py
& $py -B -m unittest -v
node --test check.test.mjs
~~~

Use verify.py for byte comparison without writing tracked summaries. The archive includes the public evidence needed to replay these statistics. Source-only pins for earlier approvals, full deployment regressions and the installed local test browser remain checkout prerequisites. No generated build is distributed. See the ZIP's offline gallery for report captures and tests. Outputs are historical statistics and engineering checks only.

## One consolidated prerequisite request

Only if a follow-up is desired, obtain independent institutional and owner clearance for a new dated, labelled, component-disjoint URL/page cohort with retained provenance and inert rendered-topic inputs, the frozen B and F-tree reference assets, standalone v6 preprocessing and score extraction, two specified head fits, one selection and one evaluation, and separately scoped matched runtime profiling. Specify source rights, permitted assets and derivatives, retention and deletion dates, resource limits and an independent custodian. Freeze the actual inventory and calendar before access. No existing grant, holdout or C1-N role is applicable. The recommended next decision is whether such data exists. Keep B meanwhile.

## Method references

The two-sided abstention design draws on [one-sided selective classification](https://arxiv.org/abs/2010.07853). Constraints are empirical screening rules, with no [Learn then Test](https://arxiv.org/abs/2110.01052) guarantee. Separate [threshold selection](https://scikit-learn.org/stable/modules/classification_threshold.html), [subgroup reporting](https://arxiv.org/abs/2010.14134) and [security evaluation hygiene](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) inform the design. See [PhreshPhish](https://arxiv.org/abs/2507.10854) for source context. No external code or models were copied. The local suffix rules retain the JDK 21 Mozilla Public Suffix List notice and MPL 2.0 terms. No new list or model distribution is proposed.
