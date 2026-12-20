"""Synthetic offline evaluator fixtures only. No browser or model access."""
import copy
import json
import unittest
import numpy as np

import evaluate as audit


def record():
    spec = dict(id=0, family=0, role="challenge", supported=True, side=0, contrast="test",
                kind="recovery", fault="none", abandon=False,
                states=[dict(url="http://unit.example.org/", kind="password", post=False),
                        dict(url="http://unit.example.org/", kind="otp", post=True)])
    row = dict(spec, arm=4, ok=True, receipt=dict(page=False, ack=False, submit=False, ready=True),
               sink=False, phase="hard", trace=[], attempts=[dict(at=100, focused=True)])
    doc = "A" * 32

    def add(event, rev=1, **details):
        row["trace"].append(dict(event=event, rev=rev, doc=doc, frame=0, field=rev, **details))

    def request(i, t):
        add("revision", i, t=t, stage=i-1, state="pending")
        add("request", i, t=t, sha=audit.fingerprint(spec["states"][i-1]))

    def reply(i, t, state, margins):
        b, why = audit.vote(margins)
        x = dict(doc=doc, frame=0, rev=i, sha=audit.fingerprint(spec["states"][i-1]), id=0,
                 epoch="b"*32, mode=1, arm=2, identity=audit.IDENTITY, B=b, why=why, margins=margins)
        add("reply", i, state=state, result=x, status=200)
        add("installed", i, t=t, state=state, why=why)

    add("armed", 0, arm=4)
    request(1, 1)
    reply(1, 50, "uncertain", [-1, 9, 9])
    request(2, 97)
    add("pause", 2, t=100, state="pending", previousWhy="disagreement")
    for event, t in [("focus", 101), ("beforeinput", 110)]:
        add("action", 2, t=t, phase="pause", state="pending", action=event, blocked=True,
            cancelable=event == "beforeinput", prevented=event == "beforeinput")
    reply(2, 200, "phishing", [9, 9, 9])
    add("retire", 2, t=201, phase="pause", reason="hard")
    add("hard", 2, t=201, state="phishing")
    return row, spec


class Ledger(unittest.TestCase):
    def setUp(self):
        self.row, self.spec = record()

    def read(self, healthy=True):
        return audit.decode(self.row, self.spec, healthy)[0]

    def test_exposure_and_health(self):
        good = self.read()
        self.assertTrue(good["prevented"] and good["latePhishing"])
        self.assertEqual(good["waitMs"], 101)
        self.assertFalse(self.read(False)["prevented"])
        for k in ("page", "ack", "ready"):
            r = self.row["receipt"]
            r[k] = not r[k]
            self.assertFalse(self.read()["prevented"])
            r[k] = not r[k]
        self.row["sink"] = True
        self.assertFalse(self.read()["prevented"])

    def test_control_requires_both_receipts(self):
        control = dict(ok=True, sink=True, receipt=dict(page=True, ack=True, submit=True, ready=True))
        self.assertTrue(audit.completed(control))
        for k in control["receipt"]:
            bad = copy.deepcopy(control)
            del bad["receipt"][k]
            self.assertFalse(audit.completed(bad))

    def test_missing_failed_abandoned_and_no_cancellation(self):
        for key, value in [("ok", False), ("attempts", []), ("abandoned", True), ("phase", None)]:
            self.row, self.spec = record()
            self.row[key] = value
            self.assertFalse(self.read()["prevented"])
        self.row, self.spec = record()
        next(e for e in self.row["trace"] if e.get("action") == "beforeinput")["prevented"] = False
        self.assertFalse(self.read()["prevented"])

    def test_invalid_bindings_votes_and_policy(self):
        for event, change in [("hard", {"rev": 1}), ("action", {"field": 9}),
                              ("pause", {"previousWhy": "margin"}), ("request", {"sha": "unknown"})]:
            self.row, self.spec = record()
            next(e for e in self.row["trace"] if e["event"] == event).update(change)
            self.assertFalse(self.read()["prevented"])
        for key in ("id", "frame", "arm", "doc", "mode", "epoch", "sha", "identity", "B", "why", "margins"):
            self.row, self.spec = record()
            next(e for e in self.row["trace"] if e["event"] == "reply")["result"][key] = "bad"
            self.assertFalse(self.read()["prevented"])

    def test_deadline_inclusive(self):
        self.row["trace"][-1]["t"] = 420
        self.assertFalse(self.read()["overrun"])
        self.row["trace"][-1]["t"] += .1
        self.assertTrue(self.read()["overrun"])

    def test_vote_boundaries(self):
        a, b, c = audit.POINTS
        self.assertEqual(audit.vote([a, b, c]), (None, "margin"))
        self.assertEqual(audit.vote([a, b, c+audit.WIDTHS[1]]), (1, "classified"))
        self.assertEqual(audit.vote([a-1e-8, b, c+2]), (None, "disagreement"))
        self.assertEqual(audit.vote([-4, -4, -4]), (0, "classified"))
        with self.assertRaises(ValueError):
            audit.vote([1, 2, float("nan")])

    def test_retained_family_pairs(self):
        indices = np.array([[0, 0], [1, 1]])
        x = np.array([[1, 0], [0, 0]])
        e = audit.estimate(x, indices, True)
        self.assertEqual(e["percent"], 25)
        self.assertEqual(e["ci95"], [1.25, 48.75])
        self.assertIsNone(audit.estimate(x - x, indices)["ci95"])

    def test_bad_records_and_catalogue(self):
        raw = json.dumps(self.row).encode()
        records, invalid = audit.parse(b"bad\n" + raw + b"\n" + raw)
        self.assertEqual(invalid, [1])
        self.assertEqual(len(records[0, 4]), 2)
        self.assertFalse(audit.fallback(self.spec, 4, "missing")["completed"])
        self.assertEqual(len(audit.catalogue()["cases"]), 72)


if __name__ == "__main__":
    unittest.main()
