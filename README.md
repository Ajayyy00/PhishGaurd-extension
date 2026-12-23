# PhishGuard Local 3.6.0

The `optimize-public` branch adds the source for the observation-only Chrome extension and its Windows companion. You can rebuild the reviewed public extension without downloading weights, signing in, installing a Windows service or changing the registry.

## Build the public extension

With Node.js 22 or newer and npm, run these commands in a fresh directory.

```powershell
git clone --single-branch --branch optimize-public https://github.com/Ajayyy00/PhishGaurd-extension.git
Set-Location PhishGaurd-extension
npm run test:final
```

This builds the 18 files in `dist/phishguard-final`, checks their SHA-256 hashes and runs ten public startup tests. Use `npm run build:final` for the build alone. The generated directory stays out of Git. The builder refuses unexpected files and changed outputs. Keep personal files and private assets out of this directory.

1. Use a dedicated Chrome 127+ profile. Open `chrome://extensions`, enable Developer mode and choose **Load unpacked**.
2. Select **dist/phishguard-final**. Pin **PhishGuard Local**. Avoid another copy with the same ID.
3. Check the popup, dashboard and settings. **Analysis unavailable** is expected here. This build has no model assets or authorized service. An unavailable result says nothing about a site's safety. Use only local test pages. Do not type personal data or credentials.

## What is included

- `deployment/local/extension` contains the observer, worker, local inference adapter and interface. The builder shares the existing project’s extraction code, suffixes, icons and styles. See [third-party notices](THIRD_PARTY_NOTICES.txt).
- `deployment/local/companion` and `manage.ps1` contain the Windows companion source and installation tooling. The authenticated reference and the CPU ONNX experiment are separate. Genuine ONNX parity, ordinary-site inference and Windows login recovery remain unverified. Do not run installation or provisioning without the custodian's environment, current rights and explicit consent. The legacy demo backend below cannot provide ML to this build.
- `deployment/local/tests` contains public tests. Test doubles stay out of the extension. The Python tests require their own Python environment and packages, including Flask, NumPy, ONNX and ONNX Runtime. The bridge compilation test requires Windows.
- `research/run1p` contains the local fixture, shared helpers and public file hashes. Historical limits describe earlier experiments and confer no access. Never commit model binaries, session records, authorization files, profiles, personal data or generated evidence.

The source snapshot was prepared from the public review for Windows checkpoint `bdabe7a9665100e14b11142fe0e485423b4d533a`. Its build paths were adapted to the developer branch. The expected file hashes are in [build.json](deployment/local/benchmarks/build.json). This branch does not contain the private checkout, training data, models or the research archive.

---

# Earlier Phase 5G developer build (3.5.7)

A Chrome MV3 research extension for observing page changes and sensitive-action context. This independent developer branch derives from the Phase 5G application and selected research source through 5F-R. **Analysis unavailable is expected.** The public service authenticates and reports health. It cannot load a detector. There is no blocking or protection guarantee. Keep this build in a dedicated profile.

## First run on Windows

Use Git, Node 22 (tested with 22.14.0 and npm 11.2.0), 64-bit Python 3.11, and desktop Chrome 127 or newer. A CPU is sufficient for the public build and tests. The full research tests also use NumPy, SciPy, scikit-learn, LightGBM and lxml. See both requirements files for exact versions. No Java, GPU, dataset or previous checkout is needed.

```powershell
git clone --single-branch --branch recent https://github.com/Ajayyy00/PhishGaurd-extension.git
Set-Location PhishGaurd-extension
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
npm ci
npm run setup
npm run build:extension
npm run verify
npm run start:backend
```

On Linux use `cd PhishGaurd-extension`, `python3.11 -m venv .venv` and `source .venv/bin/activate` after cloning. The npm commands are the same. Linux may require its OpenMP runtime for LightGBM. Linux execution has not been verified.

1. Open `chrome://extensions` in the dedicated profile. Enable **Developer mode**, choose **Load unpacked**, and select **dist/phishguard-v3** inside the clone. Pin the extension. Keep this generated directory in place. Reload the extension card and test tab after rebuilding. Avoid co-installing the old 5G copy with the same extension ID.
2. In Settings enter the one-use code printed by the foreground backend within ten minutes, press Pair and then Check. The session lasts up to one hour. Re-pair after a service or browser restart. The Flask 3.0.0 service binds only to 127.0.0.1 port 18570. Pair, health and disconnect accept authenticated extension POSTs with an empty JSON object. Never share the code or session ticket.
3. In a second terminal in the clone activate the same environment and run `npm run demo`. Visit http://127.0.0.1:18571/ and choose **Observe page**. Add and replace the read-only field. The popup should show a new revision and password context. Check the dashboard and try Rescan. No data entry is required. Stop both servers with Ctrl+C. The observer works without Flask.
4. No settings file is required. The optional variables in .env.example are process environment variables, with no automatic dotenv loading. Never add credentials. Remove automatic origin access in Settings. Disable or remove the extension to roll back.

If activation is restricted, prepend the venv to the current shell instead with `$env:Path = "$PWD\.venv\Scripts;$env:Path"`. If the port is busy, close only your own test process. If Chrome cannot see a manifest, check the generated directory and the build output. For an unexpected edit error preserve the changed build and try a new clone. For locked browser files, wait for the isolated test instance to close. Never clear a personal profile.

## Code map

| Location | Responsibility |
|---|---|
| extension/ | Manifest template, icons, popup, dashboard, settings, origin approvals, temporal watcher, worker, hybrid adapter. The shared app.js controls the views. |
| scripts/ | Deterministic assembly and verification. The observer combines 4B field classification and 5C extraction with watch.js. Only numerical helpers from 4E reach the adapter. |
| backend/ | backend.py handles pairing and service health. demo.py serves one inert local page. |
| ml/ | Static HTML reduction, F-tree and DQ2 utilities, frozen B parameters, ranking and paired metrics, disabled embedding and WASM loader interfaces. |
| research/phase1b, phase2 | Projected URL inputs, C1 feature transforms and training routines. No acquisition or private reader. |
| research/phase4b, phase4c, phase4d, phase4e, phase4ei | Field classification, shared synthetic fixture generators, numerical inference, voting and policy primitives. |
| research/phase5a | P1–P4 dependencies, cancellation and retry checks, v2 ledger scoring functions with family bootstrap. No archived enrollment logs. |
| research/phase5c, phase5cn, phase5cr | Rendered DOM and URL features, transport-neutral C1-N representation, counterbalanced HTTP/HTTPS and port plans, C1 attribution. |
| research/phase5f, phase5fr | Detector-independent timing and exposure simulation, P2-T, paired statistics and a separate synthetic Chrome harness. These files are never registered by the ordinary observer. |
| tests/ | Distribution checks, cache invalidation and rejection tests, optional headed browser exercise. Other unit tests live next to their modules. |

The watcher inspects a bounded top document, compares reduced inputs in memory and sends counts and change metadata to the worker. The worker checks the tab, document, field generation, revision and worker session. Settings persist appearance and explicitly approved origins. The observer omits query and fragment, skips input values, and sends no page content to Flask. Private-page heuristics are incomplete. Use only controlled inert documents, never personal accounts or real credentials. Automatic access is opt-in. The required loopback permission remains after removing an automatic site entry.

## Development checks

- `npm test` and `npm run verify` rebuild and run public checks. Use `node scripts/build.cjs --check` to compare existing bytes. npm installs Playwright 1.62.1 for optional browser tests. It is unnecessary for normal extension operation.
- For headed tests stop the foreground servers, set `$env:CHROME_FOR_TESTING` to an existing Chrome for Testing executable (tested version 134.0.6998.165) and optionally set `$env:PG_PYTHON` to the venv Python executable. Run `npm run test:chrome` or `node tests/browser.cjs --demo-only`. Use absolute paths. These tests use separate profiles, inert loopback pages and ignored out/ directories. No browser is downloaded automatically.
- `npm run simulate:check` exercises deterministic synthetic policies. `node research/phase5cr/transport.cjs` prints a design, not predictions. Run `python -B -m unittest discover -s research/phase5cn` for synthetic feature invariance. Historical trial logs, replay, rendered galleries and reports are intentionally absent.
- For simulation development, inspect `engine.cjs` and `simulation.cjs` under 5F and 5F-R. Use `grid.cjs` from inside research/phase5fr for the primary, timing and port panels. The full grids are computationally expensive. analyze.py expects all three local outputs in results/. browser.cjs in that directory is **separate experimental intervention code** for isolated, intercepted .test fixtures with simulated responses. No ordinary website use. Neither full study is part of setup. lock.json pins this port of the research sources only. Review deliberate edits and update affected source digests before using the checks. Old experimental attestations do not transfer.

## Model boundary and next work

C1 uses hashed character TF-IDF and standardized lexical inputs. Pretrained URLBERT v6/v4 and GTE-small contribute two URL scores and a semantic vector to the page model with 35 structural features. F-tree and C1 margins feed DQ2. Frozen B abstains for missing evidence, disagreement or insufficient DQ2 margin. See ml/decision.json and research/phase4e/features.mjs. Never treat a raw score as calibrated confidence.

This repository carries no trained weights, learned vocabulary, IDF, scaling parameters, datasets, historical private artifacts or access grants. No path setting unlocks a model. ml/urlbert.mjs and ml/embedding.py deliberately reject loading. In a separately authorized private integration, use a reviewed fail-closed broker at those interfaces to validate current rights, expiry, file sizes and SHA-256 before each permitted read. Supply verified local C1 arrays and rules, F-tree and DQ2 trees, v6/v4 ONNX and tokenizers, ONNX Runtime Web 1.22.0 WASM and a paired private GTE endpoint. The Python GTE reference expects a compatible CUDA environment and the versions listed in ml/requirements-gte.txt. No GPU runtime is installed by setup. Never put weights in this branch or in the public distribution. Require numerical parity, stale-response and privacy checks before wiring the document cache to live inference.

Keep fit, model selection, threshold choice and independent evaluation groups separate. C1-N remains a feature experiment. Test scheme and port sensitivity and investigate excessive uncertainty before reconsidering downstream fusion. Compare ranking with actual exposure and legitimate interruptions separately. Independent real-page validation requires its own authorization and labeled population. Latency and memory targets remain unresolved. These fixtures cannot establish accuracy.

The suffix rules are covered by THIRD_PARTY_NOTICES.txt. No repository-wide licence was found in the source checkout. The legacy extension package's MIT metadata is not a blanket licence for this project or its missing assets.

## Coverage 1 research

See the [repair report](research/coverage1r/REPORT.md) and [dataset review](research/coverage1r/SOURCES.md). Use coverage1r for corrected contracts. No training or deployment permission is included.

Run node --test --test-reporter=tap check.test.mjs plain.test.mjs from research/coverage1r. Complete Python integrity replay and gallery require the local review archive. Local logs, historical tables, screenshots, builds and model files are excluded. Locks identify the local review files.
