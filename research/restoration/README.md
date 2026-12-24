# PhishGuard | Original multimodal restoration

## Install the public extension

1. Keep the [unpacked directory](../../dist/phishguard-restored/) at `dist/phishguard-restored`. For a GitHub ZIP, extract it first and select the same subdirectory.
2. In Chrome 127 or newer open `chrome://extensions`, enable Developer mode and select **Load unpacked**. Choose the folder containing manifest.json. Pin **PhishGuard Restored**. Its ID is cgpglcjipdbjohglbfmlehlgcpkihogc.
3. Open the popup, Dashboard and Settings. With no authorized companion, **Analysis unavailable** is expected. Reconnect cannot issue a grant. Chrome retains the folder reference. Leave earlier installations intact.

The installed runtime uses Chrome MV3, Native Messaging and authenticated loopback Flask. Playwright is used only by test controllers. The public folder contains code, icons and pins. There is no registration, autostart, model download, heuristic substitute, public-site analysis or blocking. Do not run old provisioning scripts. Persistent ML requires deployment rights, private browser runtime files, the original CUDA GTE service, an origin-bound native host and separately authorized startup. Ordinary-site support also needs separate scope and privacy review.

## Original versus repaired

Baseline f716a73eb3c2fdc2c7afef7b742e702b75fc21ee recorded zero of 18 predictions at Run 1-P readiness. Selected lifecycle repairs come from reference 9a96f6f6460c3d127a1ab4aacdb303b28f4747fd. The earlier reference's results do not count here.

| Area | Original Run 1-P | Restoration |
|---|---|---|
| Initialization | A rejected loader promise stayed cached | Discard failed promise, release partial WASM sessions, report load stage and reset a failed dedicated worker |
| Service | Session passed to the inference worker, five-second renewal window | Keep key in MV3 worker, relay one embedding per current job, renew within 25 seconds of expiry, await offscreen closure on disconnect |
| Restart | Could lose an observer after restart | Recheck approved URL, origin consent and permission on completed navigation. Clear stale rows on changed owner, service or worker epoch |
| Identity | Secure-context UUID in page observer | Random 128-bit identity on HTTP and HTTPS. Flush pending mutations before validating a result. Bind response and display to the current observation |
| Models | N1 and I2 with frozen B | Same feature code, decision logic, hashes and reference. No reduced pipeline or alternate encoder |

C1 uses the URL projection. URLBERT-Tiny v6 and v4 use browser WASM. The original service supplies normalized GTE-small embeddings from reduced visible text. F-tree consumes both URLBERT outputs, the embedding and 35 page features. DQ2 combines C1 and F-tree. Frozen B preserves uncertainty. I2 reuses eligible per-document components, then recomputes both trees and B. The Python comparison uses the same extracted projection and context. It checks numerical inference on those inputs. This does not independently validate DOM extraction.

## Verification

From research/restoration run `node build.cjs --check` and `node --test tests/startup.cjs`. In the source checkout the original public suites live in research/run1p. Run tests/guards.py with the pinned interpreter. The review package contains a loadable public extension and verification sources. Private execution requires the original checkout and a separately authorized one-use session.

[Offline screenshot gallery](../../screenshot/MultimodalRestoration_20261224-110316/index.html) Â· [Public file hashes](benchmarks/build.json)

A script-generation error left the local evaluator incomplete and its first import failed with a syntax error. The evaluator was restored from the reviewed reference before private execution. Public regression results include 7 original JS, 8 original Python, 10 restoration JS and 3 closed-access Python tests. The first eight restoration JS tests also ran earlier and are counted once. The separate public Chrome check showed unavailable with zero observed HTTP requests.

## Functional checklist and integration status

**PASS for isolated multimodal operation. Public install is disconnected by design.** Headed Chrome for Testing 134.0.6998.165, one synthetic profile opened twice, one authorized session, no replaced trials. These fixtures have no phishing labels. Output counts measure functionality only.

| Check | Result |
|---|---|
| Public install and relaunch | PASS. With the unpacked folder specified at both launches, settings persisted and all three extension pages stayed unavailable without credentials. No ordinary profile or Windows reboot tested. |
| Authentication and initialization | PASS. All 19 pins verified. The temporary owner/SYSTEM-only deployment staged eight files. Native Messaging and the original signed Flask API connected to a ready offscreen worker and GTE service. |
| URL, DOM and semantic processing | PASS on 18 observations. Chrome ran the original extraction. Both URLBERT token sequences and GTE token IDs matched Python throughout. All GTE vectors matched, including three cache hits. |
| C1, both URLBERTs, GTE, F-tree, DQ2 and frozen B | PASS. 18 genuine predictions, 18 independent Python computations on the extracted inputs, zero mismatches in state or reason. Largest absolute differences were 2.48e-8 or less for C1, 8.65e-7 or less for v6, 1.70e-6 or less for v4 and zero for GTE, F-tree and DQ2. All below 1e-5. |
| Popup and dashboard | PASS. All 18 toolbar displays and 18 dashboards matched their accepted observation. 12 suspected phishing, 3 no alert, 3 uncertain. One margin abstention and two disagreements. No unavailability during scoring. |
| Changes, rescan and I2 reuse | PASS. Addition, replacement, manual rescan, OTP and card field changes, route and reload. Six hits each for C1, v4 and v6, three for GTE. Fifteen authenticated embedding calls. Fresh documents had no hits. |
| Tabs, service and worker restart | PASS. Two tabs kept separate state. Stopping the service removed the old result. A controller-initiated restart and readiness check restored authenticated availability without reviving it. Worker stop and fresh epoch cleared the prior state. The next four predictions followed browser relaunch. No claim of automatic service relaunch or uninterrupted inference. |
| Staleness and preferences | PASS within these checks. Field changes, outage, restart and consent removal were exercised in Chrome. Delayed replacement and duplicate relay rejection were unit checks. Dark theme persisted. No unexpected page requests recorded. |
| Cleanup | PASS. New host registration removed, ports closed, profile and staging retired, access closed. Only closure and quota markers remain in the session directory. Maximum observed temporary storage was 60,283,446 bytes. Earlier deployments and custody records were untouched. |

The private test copy added a transient comparison channel to the worker and engine, without changing the frozen scoring code. The Python reference received tuples in memory only. The public extension does not include the channel, models or staged runtime. The original Python engine and companion handler were used with the existing dependency environment. The browser build has no Playwright dependency.

**Operational limits.** Six responses exceeded 320 ms. The longest took 1,318.1 ms from extraction start through validation. The nearest-rank p95 equals that maximum with 18 observations. Extraction peaked at 12.6 ms. Maximum sampled backend RSS was 1,168,142,336 bytes, above 300 MB. These observations do not establish a protection deadline, prediction quality or everyday readiness.

[Checklist data](benchmarks/results.json) Â· [Browser observations](benchmarks/protected-1798090869533.json) Â· [Parity and service samples](benchmarks/comparison.json) Â· [Cleanup verification](benchmarks/cleanup.json)

Run `python -B verify.py` in research/restoration to recount the captured public evidence without models. Only public source, derived measurements and synthetic screenshots are included.
