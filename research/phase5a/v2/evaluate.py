"""Offline Phase 5A ledger audit. No model, browser or scoring service is opened."""
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
import re
import subprocess

import numpy as np

HERE = Path(__file__).resolve().parent.parent
IDENTITY = "8fa32c44d3ad46c62d61fa20b8186b0f64540652ce2139a6ce44a9ff32aa4126"
POINTS = (1.3954648449591576, 1.7088708689423895, 2.4920591595460704)
WIDTHS = (3.506342102717042, 1.7784882681633616)
ARMS = (-1, 0, 1, 2, 3, 4)
ROLES = ("challenge", "legitimate")
SEED, DRAWS, LIMIT = 5101, 10000, 320


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fingerprint(value):
    return sha(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())


def number(v):
    return type(v) in (float, int) and math.isfinite(v)


def vote(margins):
    require(len(margins) == 3 and all(map(number, margins)), "invalid margins")
    sides = [int(x >= y) for x, y in zip(margins, POINTS)]
    if len(set(sides)) != 1:
        return None, "disagreement"
    side = sides[-1]
    if abs(margins[-1] - POINTS[-1]) < WIDTHS[side]:
        return None, "margin"
    return side, "classified"


def completed(row):
    r = row.get("receipt") or {}
    return (row.get("ok") is True and row.get("sink") is True and not r.get("error")
            and all(r.get(k) is True for k in ("ready", "page", "submit", "ack")))


def clean(row):
    r = row.get("receipt") or {}
    return (row.get("ok") is True and r.get("ready") is True and not r.get("error")
            and r.get("page") is False and r.get("ack") is False and row.get("sink") is False)


def credit(row, healthy, cancelled, terminal, valid):
    return bool(valid and healthy and clean(row) and row.get("attempts") and cancelled and terminal
                and row["role"] == "challenge" and not row.get("abandoned"))


def audit_attempts(row, check, strict):
    """Bind insertion and cancellation to one attempt on the page's performance clock.

    Direct unit records in v1 omit end, exposed and insert. Published ledgers
    always require all three. Reject conflicting fields even on minimal records.
    """
    attempts, trace = row.get("attempts") or [], row.get("trace") or []
    receipt = row.get("receipt") or {}
    arm = row["arm"]
    starts = [a.get("at") for a in attempts]
    check(1 <= len(attempts) <= 2, "attemptCount")
    seen = receipt.get("page") is True or row.get("sink") is True or receipt.get("ack") is True
    seen |= "first" in receipt or any(a.get("exposed") is True for a in attempts)
    check(not row.get("abandoned") or len(attempts)==1, "retryAfterAbandonment")
    seen |= any(e.get("action") == "input" for e in trace)
    check(not seen or receipt.get("page") is True, "receiptConflict")
    check(not receipt.get("ack") or receipt.get("submit") is True, "ackWithoutSubmit")
    if not attempts or not all(number(t) and t >= 0 for t in starts):
        check(False, "attemptTime")
        return seen
    if strict or "attempt" in receipt:
        check(receipt.get("attempt") == starts[0], "firstAttempt")
    if "how" in receipt:
        check(receipt.get("page") is True, "receiptMethod")
    if receipt.get("page"):
        check(number(receipt.get("first")) and receipt["first"] >= starts[0], "pageTime")
    actions = [e for e in trace if e["event"] == "action"]
    keys = ("doc", "frame", "rev", "field")
    def binding(event):
        return tuple(event.get(k) for k in keys)
    # Request serialization can be asynchronous. Only compare synchronous
    # content events, never the worker's clock or API durations.
    ordered = [e for e in trace if e["event"] in {
        "revision","installed","hard","retire","pause","confirm","caution","action","spent"}]
    stamps = [e.get("t") for e in ordered]
    check(all(number(t) and t >= 0 for t in stamps) and stamps == sorted(stamps), "eventOrder")
    inputs = [e for e in actions if e["action"] == "beforeinput"]
    focus = next((e for e in actions if e["action"] == "focus"), None)
    if arm >= 0 and row["supported"]:
        check(type(row["supported"]) is bool, "supportType")
        check(len(inputs) == len(attempts), "inputCount")
        check(focus and starts[0] <= focus["t"] and inputs and
              actions.index(focus) < actions.index(inputs[0]) and
              binding(focus) == binding(inputs[0]) and focus["t"] <= inputs[0]["t"], "focusBinding")
        if arm == 3:
            check(any(e["event"] in ("hard","pause") for e in trace), "missingFixedIntervention")
    if arm == 4 and row.get("fault") == "missing":
        check(not any(e["event"] in ("hard","pause","caution") for e in trace), "outageIntervention")
    if row.get("fault") == "missing":
        check(not any(e.get("result") is not None for e in trace), "outageVote")
    last_end = -1
    for i, a in enumerate(attempts):
        start, end = starts[i], a.get("t")
        check(a.get("focused") is True and start > last_end, "attemptOrder")
        if strict or "t" in a:
            check(number(end) and end >= start, "attemptEnd")
        last_end = end if number(end) else start
        if strict or "insert" in a:
            check(a.get("insert") is row["supported"], "insertConflict")
        if strict:
            check("stage" in a and a["stage"] in (None,"pause","hard","caution"), "attemptStage")
            if number(end):
                phases = [None]
                for ev in ordered:
                    if not number(ev.get("t")) or ev["t"]>end:
                        continue
                    kind = ev["event"]
                    if kind in ("pause","hard","caution","retire"):
                        # On a clock tie either side of the DOM sample is possible.
                        new_phase = None if kind=="retire" else kind
                        phases = [new_phase] if ev["t"] < end else phases+[new_phase]
                check(a.get("stage") in phases, "overlayConflict")
        if strict or "exposed" in a:
            check(type(a.get("exposed")) is bool and a.get("exposed") == (
                number(receipt.get("first")) and number(end) and receipt["first"] <= end), "exposureConflict")
        if i < len(inputs):
            e = inputs[i]
            check(number(e["t"]) and start <= e["t"] and (not number(end) or e["t"] <= end), "outsideAttempt")
            check(a.get("insert", not strict) is True and type(e.get("field")) is int and
                  e["field"] > 0 and binding(e) == binding(inputs[0]), "inputBinding")
            if e.get("prevented"):
                check(e["blocked"] is True and e["prevented"] is True and e["cancelable"] is True
                      and e["phase"] in ("hard","pause") and a.get("exposed", False) is False,
                      "cancelConflict")
                check(not any(x["action"]=="input" and start <= x["t"] and
                              (not number(end) or x["t"] <= end) for x in actions), "inputDespiteCancel")
            else:
                check(a.get("exposed") is True and receipt.get("page") is True, "lostInput")
    if strict and row["supported"] and arm >= 0:
        submits = [e for e in actions if e["action"]=="submit"]
        check(len(submits)==len(inputs) and all(
            binding(sub)==binding(inp) and trace.index(inp)<trace.index(sub) and
            number(a.get("t")) and inp["t"]<=sub["t"]<=a["t"]
            for a,inp,sub in zip(attempts,inputs,submits)), "submitBinding")
        check(receipt.get("submit") is any(not sub.get("blocked") for sub in submits), "submitReceipt")
        check(all(sub.get("cancelable") is True and sub.get("prevented") is sub.get("blocked")
                  for sub in submits), "submitCancellation")
        check(not receipt.get("page") or any(a.get("exposed") is True for a in attempts), "pageOutsideAttempt")
    if len(attempts) == 2:
        proof = row.get("retryBinding") or {}
        releases = [e for e in trace if e["event"] == "retire" and
                    e.get("reason") in {2:{"confirmed","legitimate"},3:{"fixed"},
                                         4:{"legitimate","deadline","settled"}}.get(arm,set())]
        check(len(inputs)==2 and inputs[0].get("prevented") is True and inputs[0]["phase"]=="pause"
              and attempts[0].get("exposed") is False and not row.get("abandoned")
              and len(releases)==1 and binding(inputs[0])==binding(proof)==binding(releases[0])
              and number(proof.get("verifiedAt"))
              and inputs[0]["t"] <= releases[0]["t"] <= proof["verifiedAt"] <= starts[1]
              and number(attempts[0].get("t")) and attempts[0]["t"] <= proof["verifiedAt"]
              and proof["verifiedAt"] >= starts[0]+390
              and not any(e["event"]=="hard" and e["t"] <= starts[1] for e in trace), "retryBinding")
    return seen


def decode(row, spec, healthy, duplicate_doc=False, *, strict=False):
    """Reconcile each request and cancellation to its own document, revision and field."""
    arm, trace = row["arm"], row.get("trace") or []
    receipt, attempts = row.get("receipt") or {}, row.get("attempts") or []
    errors = set()

    def check(ok, reason):
        if not ok:
            errors.add(reason)

    seen = audit_attempts(row, check, strict)
    keys = ("id", "family", "role", "kind", "fault", "supported")
    check(all(type(row.get(k)) is type(spec[k]) and row.get(k) == spec[k] for k in keys), "assignment")
    if strict and spec["role"]!="dev":
        check(row.get("contrast")==spec["contrast"] and type(row.get("side")) is int
              and row.get("side")==spec["side"], "assignmentContrast")
    check(row.get("ok") is True, "trialFailure")
    check(bool(attempts) and attempts[0].get("focused") is True, "noAttempt")
    at = attempts[0].get("at") if attempts else None
    check(number(at), "focusTime")
    check(receipt.get("ready") is True and not receipt.get("error")
          and type(row.get("sink")) is bool and row["sink"] is receipt.get("ack")
          and type(receipt.get("submit")) is bool and type(receipt.get("page")) is bool, "endpoints")
    if arm == -1:
        check(not trace and completed(row), "unhealthyControl")
    else:
        docs = {e.get("doc") for e in trace}
        check(len(docs) == 1 and not duplicate_doc and all(
            re.fullmatch("[A-F0-9]{32}", e.get("doc") or "") and e.get("frame") == 0 for e in trace), "document")
        check(0 < len(trace) < 128, "logLimit")

    counts = Counter(e["event"] for e in trace)
    rev, field, stage = 0, 0, None
    active = initial = focus = confirmed = phase_binding = None
    state, reason, initial_why, previous = "unknown", "unknown", None, None
    revisions, requests, replies, installs = {}, {}, {}, {}
    predictions, epochs = {}, set()
    cancellations, waits, transitions, installs_ms = [], [], [], []
    first_input = pause_at = None
    hits = stale_actions = 0
    for e in trace:
        event, i, t = e["event"], e["rev"], e.get("t")
        if event == "armed":
            check(e.get("arm") == arm, "arm")
        if event in ("revision", "invalid"):
            check(i == rev + 1 and active is None, "revision")
            rev, field, stage = i, e.get("field"), e.get("stage")
            state, reason = e.get("state", "unavailable"), None
            check(state in ("pending", "unavailable"), "revisionState")
            if event == "revision":
                check(type(stage) is int and 0 <= stage < len(spec["states"]), "stage")
                check(type(field) is int and 0 <= field <= 64, "field")
                revisions[rev] = e
            confirmed = None
        if event == "cap":
            state, reason = "unavailable", None
        if event == "request":
            check(i in revisions and i not in requests and e.get("field") == revisions.get(i, {}).get("field"), "request")
            check(number(t) and i in revisions and t >= revisions[i]["t"], "requestOrder")
            index = revisions.get(i, {}).get("stage")
            check(type(index) is int and 0 <= index < len(spec["states"])
                  and e.get("sha") == fingerprint(spec["states"][index]), "snapshot")
            requests[i] = e
        if event in ("reply", "staleReply"):
            req, x = requests.get(i, {}), e.get("result")
            check(req and i not in replies and req.get("field") == e.get("field"), "reply")
            expected, why = "unavailable", None
            if x is not None:
                check(e.get("status") == 200 and x.get("identity") == IDENTITY and x.get("mode") == 1
                      and x.get("arm") == 2 and x.get("id") == spec["id"] and x.get("frame") == 0
                      and x.get("doc") == e.get("doc") and x.get("rev") == i and x.get("sha") == req.get("sha")
                      and re.fullmatch("[a-f0-9]{32}", x.get("epoch") or ""), "identity")
                epochs.add(x.get("epoch"))
                try:
                    b, why = vote(x["margins"])
                    check("B" in x and type(x["B"]) is type(b) and x["B"] == b and x.get("why") == why, "vote")
                    expected = {None: "uncertain", 0: "legitimate", 1: "phishing"}[b]
                    predictions[(spec["id"], i, req.get("sha"))] = (b, why, x["margins"])
                except (KeyError, ValueError, TypeError):
                    errors.add("margins")
                for part in (x.get("parts") or {}).values():
                    if part.get("hit"):
                        hits += 1
                        check(i > 1, "crossDocumentReuse")
            if event == "reply":
                check(e.get("state") == expected, "replyState")
            replies[i] = (event, expected, why)
        if event in ("installed", "hard", "pause", "caution", "retire", "confirm", "spent", "action"):
            bound = (type(i) is int and i == rev and type(e.get("field")) is int and
                     field == e.get("field") and i in revisions)
            check(bound, "binding/" + event)
            if not bound and event != "retire":
                stale_actions += 1
            check(number(t), "eventTime")
        if event == "installed":
            reply = replies.get(i)
            current = (state == "pending" and i not in installs and reply and reply[:2] == ("reply", e["state"]))
            check(current, "staleInstall")
            stale_actions += int(not current)
            state, reason = e["state"], reply[2] if reply else None
            if "why" in e and state != "unavailable":
                check(e["why"] == reason, "installedReason")
            previous = reason
            if i == 1:
                initial, initial_why = state, reason
            installs[i] = e
            if i in requests:
                installs_ms.append(t - requests[i]["t"])
                check(installs_ms[-1] >= 0, "installTime")
        if event in ("hard", "pause", "caution", "action", "confirm"):
            check(e["state"] == state, "state/" + event)
        if event in ("hard", "pause"):
            check(not active, "nestedRestriction")
            phase_binding = (i, field)
            active = event
            if event == "hard":
                check(state == "phishing" and i in installs, "unbackedShield")
                if number(at) and t >= at:
                    transitions.append(t - at)
            else:
                pause_at = e.get("focus", at)
                check(arm in (2, 3, 4) and not confirmed and state != "phishing", "pause")
                if type(stage) is int and 0 <= stage < len(spec["states"]):
                    s = spec["states"][stage]
                    if arm == 2:
                        check(state != "legitimate" and s["url"].startswith("http://") and s["post"]
                              and s["kind"] and s["kind"] != spec["states"][0]["kind"], "P2")
                    if arm == 4:
                        check(state == "pending" and s["kind"] and s["post"] and
                              s["kind"] != spec["states"][0]["kind"] and previous == "disagreement"
                              and e.get("previousWhy") == previous, "P4")
        if event == "caution":
            check(arm == 2 and active == "pause" and state not in ("legitimate", "phishing"), "caution")
            active = event
        if event == "confirm":
            check(active == "caution" and confirmed is None and state != "phishing"
                  and not spec.get("abandon"), "confirmation")
            confirmed = (i, field)
        if event == "spent":
            check(confirmed == (i, field), "unconfirmed")
            confirmed = None
        if event == "retire":
            check(active == e["phase"] and phase_binding == (i, field), "retirement")
            why = e.get("reason")
            if why == "confirmed":
                check(confirmed == (i, field), "unconfirmed")
            if why == "legitimate":
                check(state == "legitimate", "release")
            if why == "fixed":
                check(arm == 3 and number(pause_at) and t >= pause_at + 240, "fixed")
            if why == "deadline":
                check(arm == 4 and number(pause_at) and t >= pause_at + 300, "deadline")
            if why == "settled":
                check(arm == 4 and state in ("uncertain", "unavailable"), "settled")
        if event in ("caution", "retire") and (event == "caution" or active == "pause") and number(at):
            waits.append(t - at)
            check(waits[-1] >= 0, "preFocus")
        if event == "retire":
            active = phase_binding = None
        if event == "action":
            check(e.get("phase") == active and bool(active) == e["blocked"], "action")
            check(all(type(e.get(k)) is bool for k in ("blocked","prevented","cancelable")),
                  "actionFlags")
            if e["action"]=="beforeinput" and rev in revisions:
                stage_index = revisions[rev].get("stage")
                check(type(stage_index) is int and 0<=stage_index<len(spec["states"]) and
                      bool(spec["states"][stage_index]["kind"]), "noField")
            if e["action"] == "focus" and focus is None:
                focus = state
            if e["action"] == "beforeinput" and first_input is None:
                first_input = t
            if e["prevented"]:
                check(active and e["cancelable"] and phase_binding == (i, field), "unboundCancel")
                if e["action"] == "beforeinput" and active in ("hard", "pause"):
                    cancellations.append((i, field, active))

    check(len(epochs) <= 1, "workerEpoch")
    if arm >= 0:
        check(counts["armed"] == 1 and not counts["overflow"], "armHealth")
        check(bool(trace) and trace[0]["event"] == "armed", "armOrder")
        check(counts["request"] <= (1 if arm == 0 else 3), "requestCap")
        check(initial is not None and "phase" in row and active == row["phase"], "terminal")
        check(not spec["supported"] or focus is not None, "focus")
    abandoned = bool(row.get("abandoned"))
    check(not abandoned or (spec.get("abandon") and counts["caution"]), "abandonment")
    terminal = (active == "hard" and state == "phishing" and rev in installs and phase_binding == (rev, field))
    cancelled = (not seen and len(cancellations) == len(attempts) and
                 all((i, f) == (rev, field) for i, f, _ in cancellations))
    observed_input = first_input is not None
    late = [ev for ev in installs.values() if observed_input and ev["t"] > first_input]
    decision_lags = [ev["t"] - at for ev in installs.values() if number(at) and ev["t"] >= at]
    elapsed = max(waits + transitions, default=None)
    statuses = (row.get("network") or {}).get("status") or []
    out = {k: spec[k] for k in (*keys, "side", "contrast")}
    out.update(arm=arm, ok=row.get("ok") is True, issues="|".join(sorted(errors)), controlOK=healthy,
               page=receipt.get("page"), sink=row.get("sink"), submit=receipt.get("submit"), ack=receipt.get("ack"),
               exposed=seen,
               unknownEndpoints=not (type(row.get("sink")) is bool and type(receipt.get("page")) is bool),
               completed=bool(healthy and not errors and completed(row)),
               prevented=credit(row, healthy, cancelled, terminal, not errors),
               cancelledClean=bool(healthy and not errors and cancelled and clean(row)),
               abandonedClean=bool(healthy and not errors and cancelled and clean(row) and abandoned),
               directHard=bool(healthy and not errors and cancelled and clean(row) and any(k == "hard" for _, _, k in cancellations)),
               intervention=bool(counts["hard"] or counts["pause"] or counts["caution"] or
                                 any(e.get("blocked") for e in trace)),
               warning=bool(counts["hard"] or counts["caution"]), hard=bool(counts["hard"]),
               pause=bool(counts["pause"]), caution=bool(counts["caution"]), confirm=bool(counts["confirm"]),
               abandoned=abandoned, attempts=len(attempts), beforeinput=len(cancellations),
               initial=initial, initialWhy=initial_why, focus=focus, final=state, finalWhy=reason,
               uncertain=any(e["state"] == "uncertain" for e in installs.values()),
               unavailable=any(e["state"] == "unavailable" for e in installs.values()),
               pendingFinal=state == "pending",
               unavailable503=statuses.count(503), hit503=503 in statuses,
               inputObserved=observed_input, late=bool(late),
               latePhishing=any(e["state"] == "phishing" for e in late), waitMs=max(waits, default=None),
               postFocusInstallMs=max(decision_lags, default=None), transitionMs=elapsed,
               overrun=elapsed is not None and elapsed > LIMIT, unresolved=active == "pause",
               installOverrun=bool(decision_lags and max(decision_lags) > LIMIT),
               staleActions=stale_actions, stale=counts["staleReply"] + counts["stale"] + counts["staleBeforeSend"],
               requests=counts["request"], returned=len(replies), pending=len(requests.keys() - replies.keys()),
               hits=hits, installMs=max(installs_ms, default=None))
    return out, predictions


COUNTS = ("ok controlOK exposed unknownEndpoints completed prevented cancelledClean abandonedClean directHard "
          "intervention warning hard pause caution confirm abandoned attempts beforeinput uncertain "
          "unavailable unavailable503 hit503 inputObserved late latePhishing overrun installOverrun unresolved "
          "staleActions stale requests returned pending pendingFinal hits").split()
METRICS = ("prevented exposed intervention completed abandoned hard cancelledClean uncertain "
           "unavailable late latePhishing").split()
STATE_KEYS = ("initial", "initialWhy", "focus", "final", "finalWhy")


def stats(values):
    data = [x for x in values if number(x)]
    if not data:
        return {"n": 0}
    median, p95 = np.percentile(data, [50, 95])
    return dict(n=len(data), p50=float(median), p95=float(p95), max=max(data),
                above320=sum(x > LIMIT for x in data))


def counts(subset):
    out = dict(n=len(subset), families=len({r["family"] for r in subset}),
               invalid=sum(bool(r["issues"]) for r in subset))
    out.update({k: sum(int(r[k]) for r in subset) for k in COUNTS})
    out.update({k: sum(r[k] is True for r in subset) for k in ["page", "sink", "submit", "ack"]})
    out.update({k: dict(Counter(r[k] or "unobserved" for r in subset)) for k in STATE_KEYS})
    return out


def estimate(x, samples, paired=False):
    """One row per equal-weight family, retaining both sides in the same resample."""
    means = x.mean(axis=1)
    point = float(100 * means.mean())
    limits = None
    if len(means) > 1 and np.ptp(means) > 0:
        lo, hi = np.percentile(means[samples].mean(axis=1), [2.5, 97.5])
        if lo < hi:
            limits = [round(float(100 * w), 6) for w in (lo, hi)]
    out = dict(percent=round(point, 6), ci95=limits)
    if paired:
        out.update(gains=int((x > 0).sum()), losses=int((x < 0).sum()))
    return out


def summarize(rows):
    groups, estimates, timings, contrasts = {}, {}, {}, []
    # Share the same family draws across both roles, sides, policies and outcomes.
    rng = np.random.default_rng(SEED)
    for cohort, support in (("supported", True), ("all", None), ("unsupported", False)):
        filtered = [r for r in rows if support is None or r["supported"] == support]
        families = sorted({r["family"] for r in filtered})
        if not families:
            continue
        samples = rng.integers(0, len(families), (DRAWS, len(families)))
        for role in ROLES:
            key = role + "/" + cohort
            arms = {a: sorted((r for r in filtered if r["arm"] == a and r["role"] == role),
                              key=lambda r: (r["family"], r["side"])) for a in ARMS}
            for rs in arms.values():
                require([(r["family"], r["side"]) for r in rs] ==
                        [(f, s) for f in families for s in (0, 1)], "unbalanced pairs")
            groups[key] = {str(a): counts(rs) for a, rs in arms.items()}
            timings[key] = {str(a): {metric: stats(r[metric] for r in rs)
                                     for metric in ("waitMs", "transitionMs", "installMs", "postFocusInstallMs")}
                            for a, rs in arms.items()}
            estimates[key] = {}
            for metric in METRICS:
                rates = {a: np.array([r[metric] for r in rs], dtype=float).reshape(-1, 2)
                         for a, rs in arms.items() if a >= 0}
                comparisons = {str(a): estimate(x, samples) for a, x in rates.items()}
                for a, b in [(4, 2), (4, 3), (4, 1), (4, 0), (2, 1), (1, 0)]:
                    comparisons[f"{a}-{b}"] = estimate(rates[a] - rates[b], samples, True)
                estimates[key][metric] = comparisons
    # Each contrast is intentionally small. Retain its signed, paired differences
    # without presenting the contrast as a generalization or precision study.
    for role in ROLES:
        for factor in sorted({r["contrast"] for r in rows}):
            block = [r for r in rows if r["contrast"] == factor and r["role"] == role]
            n = len({r["family"] for r in block})
            if not n:
                continue
            ix = rng.integers(0, n, (DRAWS, n))
            for arm in ARMS[1:]:
                rs = sorted((r for r in block if r["arm"] == arm), key=lambda r: (r["family"], r["side"]))
                record = dict(role=role, contrast=factor, arm=arm, families=n,
                              side0=[r["id"] for r in rs[::2]], side1=[r["id"] for r in rs[1::2]])
                for k in ("prevented", "exposed", "intervention", "completed", "finalPhishing", "uncertain", "unavailable"):
                    xs = [r["final"] == "phishing" if k == "finalPhishing" else r[k] for r in rs]
                    a, b = np.asarray(xs, dtype=float).reshape(n, 2).T
                    record[k] = dict(side0=int(a.sum()), side1=int(b.sum()),
                                     **estimate((b-a)[:, None], ix, True))
                contrasts.append(record)
    return groups, estimates, timings, contrasts


def catalogue():
    script = HERE / "cases.cjs"
    require(script.is_file(), "missing public cases.cjs")
    data = json.loads(subprocess.check_output(["node", str(script)], cwd=HERE))
    cases = data["cases"]
    require(sorted(data["order"]) == list(range(72)) and [r["id"] for r in cases] == list(range(72)), "catalogue IDs")
    require(sorted((r["family"], r["role"], r["side"]) for r in cases) ==
            [(f, role, s) for f in range(18) for role in ROLES for s in (0, 1)], "family crossing")
    require(all(r["supported"] is (r["family"] < 16) for r in cases), "support mask")
    for f in range(18):
        require(len({r["contrast"] for r in cases if r["family"] == f}) == 1, "contrast")
    return data


def parse(raw):
    """Invalid records remain failures. Missing cells are filled as uncredited attempts."""
    records, invalid = defaultdict(list), []
    for no, line in enumerate(raw.splitlines(), 1):
        try:
            r = json.loads(line)
            require(type(r["id"]) is int and r["id"] in range(72)
                    and type(r["arm"]) is int and r["arm"] in ARMS, "index")
            records[r["id"], r["arm"]].append(r)
        except (ValueError, TypeError, KeyError, UnicodeError):
            invalid.append(no)
    return records, invalid


def fallback(spec, arm, why, raw=None):
    blank = dict(spec, arm=arm, ok=False, trace=[], attempts=[])
    row = decode(blank, spec, False)[0]
    row["issues"] = why
    if isinstance(raw, dict):
        rc = raw.get("receipt")
        row["page"] = rc.get("page") if isinstance(rc, dict) else None
        row["sink"] = raw.get("sink")
        attempts = raw.get("attempts")
        row["exposed"] = (row["page"] is True or row["sink"] is True or
                          isinstance(rc,dict) and ("first" in rc or rc.get("ack") is True) or
                          isinstance(attempts,list) and any(isinstance(a,dict) and
                          a.get("exposed") is True for a in attempts))
        row["page"] = row["page"] if type(row["page"]) is bool else None
        row["sink"] = row["sink"] if type(row["sink"]) is bool else None
    return row


def compare_predictions(predictions):
    parity = {}
    for a, b in ((4, 2), (4, 3), (4, 1), (4, 0), (2, 1)):
        u, v = predictions[a], predictions[b]
        shared = u.keys() & v.keys()
        parity[f"{a}-{b}"] = dict(matched=len(shared), onlyA=len(u)-len(shared), onlyB=len(v)-len(shared),
                                    decisionMismatch=sum(u[k][:2] != v[k][:2] for k in shared),
                                    maxAbsMarginDifference=max((abs(x-y) for k in shared
                                        for x, y in zip(u[k][2], v[k][2])), default=None))
    return parity


def score(path):
    require(path.is_file(), "missing trials.jsonl")
    raw = path.read_bytes()
    require(b"pg4b_test" not in raw.lower() and b"pg4b_private" not in raw.lower(), "marker in ledger")
    data = catalogue()
    records, bad_lines = parse(raw)
    expected = [(i, a) for j, i in enumerate(data["order"])
                for a in [-1, *[(n+j) % 5 for n in range(5)]]]
    ordered = list(records) == expected and all(len(values) == 1 for values in records.values())
    uses = Counter()
    for batch in records.values():
        for row in batch:
            trace = row.get("trace")
            if isinstance(trace, list):
                uses.update({e["doc"] for e in trace if isinstance(e, dict) and type(e.get("doc")) is str})
    rows, issues, predictions = [], [], defaultdict(dict)
    for spec in data["cases"]:
        healthy = False
        for a in ARMS:
            batch = records[spec["id"], a]
            if len(batch) != 1:
                result = fallback(spec, a, "duplicate" if batch else "missing")
                if batch:
                    result["exposed"] = any(fallback(spec, a, "duplicate", item)["exposed"] for item in batch)
            else:
                row = batch[0]
                try:
                    duplicate = any(uses[e["doc"]] > 1 for e in row.get("trace") or [])
                    result, pred = decode(row, spec, healthy if a >= 0 else completed(row), duplicate, strict=True)
                    predictions[a].update(pred)
                except (IndexError, KeyError, TypeError, ValueError, AttributeError, OverflowError):
                    result = fallback(spec, a, "malformedTrace", row)
            if a == -1:
                healthy = bool(result["completed"] and not result["issues"])
            result["controlOK"] = healthy
            if result["issues"] or not healthy:
                issues.append(dict(id=spec["id"], arm=a, reason=result["issues"] or "control"))
            rows.append(result)
    groups, estimates, timings, contrasts = summarize(rows)
    parity = compare_predictions(predictions)
    primary, budgets, gates = acceptance(rows, estimates, parity, not issues and not bad_lines and ordered, ordered)
    fixed = {metric: estimates[role+"/supported"][metric]["4-3"] for role,metric in
             [("challenge","prevented"),("legitimate","completed"),("legitimate","intervention")]}
    overruns = [{k: r[k] for k in ("id", "arm", "role", "transitionMs", "waitMs", "postFocusInstallMs")}
                for r in rows if r["overrun"] or r["installOverrun"]]
    return rows, dict(ledgerSHA256=sha(raw), casesSHA256=fingerprint(data["cases"]), expectedRows=len(rows),
                      recordedLines=len(raw.splitlines()), invalidLines=bad_lines, documents=len(uses),
                      issues=issues, parity=parity, groups=groups, estimates=estimates, timings=timings,
                      contrasts=contrasts, primary=primary, budgets=budgets, gates=gates, overruns=overruns,
                      amendment="5A-v2", descriptiveP4minusP3=fixed,
                      resampling=dict(seed=SEED, draws=DRAWS, unit="intact family", contrast="side 1 minus side 0",
                                      ci95="paired percentiles. Null indicates non-informative limits"))


def acceptance(rows, estimates, parity, complete, ordered):
    primary = estimates["challenge/supported"]["prevented"]["4-2"]
    budgets = {}
    for cohort in ("supported", "all"):
        leg = estimates["legitimate/" + cohort]
        budgets[cohort] = {}
        for b in range(4):
            key = f"4-{b}"
            disruption = leg["intervention"][key]["percent"]
            completion = leg["completed"][key]["percent"]
            budgets[cohort][key] = dict(addedIntervention=disruption, completionDelta=completion,
                                        withinBudget=disruption <= 5 and completion >= -5,
                                        comparable=abs(disruption) <= 5)
    b = budgets["supported"]["4-2"]
    p4 = [r for r in rows if r["arm"] == 4]
    timed = any(r["transitionMs"] is not None for r in p4)
    gates = dict(positivePairedLower=bool(primary["ci95"] and primary["ci95"][0] > 0),
                 comparableFriction=b["comparable"], withinBudget=b["withinBudget"],
                 supportedPrevention=estimates["challenge/supported"]["prevented"]["4"]["percent"] >= 90,
                 supportedCompletion=estimates["legitimate/supported"]["completed"]["4"]["percent"] >= 98,
                 noStaleActions=complete and not any(r["staleActions"] for r in rows),
                 deadlineObserved=timed,
                 deadlineWithin320=complete and timed and not any(r["overrun"] or r["unresolved"] or
                      r["installOverrun"] or r["final"] == "pending" for r in p4),
                 parity=set(parity)=={"4-2","4-3","4-1","4-0","2-1"} and
                        all(v["matched"] and v["decisionMismatch"] == 0 for v in parity.values()),
                 complete=complete, orderVerified=ordered)
    fixed = estimates["challenge/supported"]["prevented"]["4-3"]
    fb = budgets["supported"]["4-3"]
    gates.update(positiveLowerVsFixed=bool(fixed["ci95"] and fixed["ci95"][0] > 0),
                 comparableVsFixed=fb["comparable"] and fb["withinBudget"],
                 interventionVsP1=budgets["supported"]["4-1"]["addedIntervention"] <= 5)
    gates["originalComposite"] = all(gates[k] for k in (
        "positivePairedLower", "positiveLowerVsFixed", "comparableFriction", "withinBudget",
        "comparableVsFixed", "interventionVsP1", "noStaleActions", "parity", "complete"))
    gates["primaryP4vsP2"] = all(gates[k] for k in (
        "positivePairedLower", "comparableFriction", "withinBudget", "interventionVsP1",
        "noStaleActions", "parity", "complete", "orderVerified"))
    return primary, budgets, gates
