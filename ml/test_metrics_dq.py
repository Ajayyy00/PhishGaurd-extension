"""Synthetic checks for fixed decisions, retrospective ranking and paired support."""
import json
import unittest

import numpy as np
from scipy.stats import beta
from sklearn.metrics import (auc, average_precision_score, precision_recall_curve,
                             roc_auc_score)

from metrics_dq import paired, rank, summarize, threshold


class TestDecisionMetrics(unittest.TestCase):
    def test_sparse_benign_threshold(self):
        self.assertIsNone(threshold([]))
        self.assertIsNone(threshold([np.nan, np.inf, -np.inf] + [0.] * 367))
        self.assertEqual(threshold([1.] * 368), np.nextafter(1., np.inf))
        self.assertIsNone(threshold([np.finfo(float).max] * 368))
        for invalid in [0., 1., np.nan]:
            with self.assertRaises(ValueError):
                threshold([.1], invalid)

    def test_threshold_largest_feasible_k_and_boundary_ties(self):
        s = np.arange(1000, dtype=float)
        cut = threshold(s)
        k = int((s >= cut).sum())
        self.assertLessEqual(beta.ppf(.975, k+1, 1000-k), .01)
        self.assertGreater(beta.ppf(.975, k+2, 999-k), .01)
        self.assertEqual(k, 3)
        s[-8:] = 999.
        self.assertEqual(int((s >= threshold(s)).sum()), 0)

    def test_rank_matches_reference_and_ties(self):
        y = np.arange(2500) % 2
        scores = np.random.default_rng(8).integers(0, 25, size=len(y)).astype(float)
        out = rank(np.r_[y, 0, 1], np.r_[scores, np.nan, np.inf])
        p, r, _ = precision_recall_curve(y, scores)
        self.assertAlmostEqual(out['ap'], average_precision_score(y, scores))
        self.assertAlmostEqual(out['roc'], roc_auc_score(y, scores))
        self.assertAlmostEqual(out['pr'], auc(r, p))
        self.assertEqual(out['missing'], 2)
        for key in ('r1', 'r05', 'r01'):
            self.assertEqual(out[key], 0.)
        y = [0]*100 + [1, 1]
        s = [0]*98 + [.75, .75, .75, 1.]
        self.assertEqual(rank(y, s)['r1'], .5)
        self.assertIsNone(rank(y, s)['r05'])
        self.assertIsNone(rank(y[:-3]+[1], s[:-3]+[1])['r1'])

    def test_ceiling_denominators(self):
        for b, key in [(100, 'r1'), (200, 'r05'), (1000, 'r01')]:
            y, s = [1]+[0]*b, [1., 2.]+[0.]*(b-1)
            self.assertEqual(rank(y, s)[key], 1.)
            s[-1] = np.nan
            self.assertIsNone(rank(y, s)[key])

    def test_constraints_and_bounds(self):
        m = summarize([0, 1, 1, 0, 0, 1], None, [0, 1, np.nan, np.nan, 0, 0])
        self.assertEqual([m[k] for k in ('tp', 'fp', 'tn', 'fn')], [1, 0, 2, 1])
        self.assertEqual(m['missing'], [1, 1])
        self.assertEqual(m['recall_bounds'], [1/3, 2/3])
        self.assertEqual(m['fpr_bounds'], [0., 1/3])
        self.assertEqual(m['accuracy'], .75)
        self.assertEqual(m['coverage'], 2/3)
        self.assertEqual(m['precision'], 1.)
        self.assertEqual(m['f1'], 2/3)
        self.assertIsNone(m['rank'])
        self.assertGreater(m['ci95']['fpr'][1], 0.)
        self.assertLess(m['ci95']['precision'][0], 1.)
        self.assertLess(m['ci95']['f1'][0], m['f1'])
        self.assertLess(m['f1'], m['ci95']['f1'][1])

    def test_unavailable_and_no_class(self):
        for m in [summarize([], [], []), summarize([0], [0.], [np.nan])]:
            self.assertIsNone(m['accuracy'])
            self.assertIsNone(m['f1'])
            self.assertIsNone(m['rank']['roc'])
            json.dumps(m, allow_nan=False)
        self.assertIsNone(summarize([0], [1.], [0])['precision'])

    def test_paired_direction_and_sparse_support(self):
        a = [0, 0, 1, np.nan, 1, 1, 0, 1]
        b = [1, 1, 0, 1, 0, 0, 1, np.nan]
        out = paired([0]*4+[1]*4, a, b, ['root']*8)
        self.assertEqual(out['recall']['plus'], 2)
        self.assertEqual(out['recall']['minus'], 1)
        self.assertEqual(out['recall']['delta'], 1/3)
        self.assertEqual(out['fpr']['delta'], -1/3)
        self.assertEqual(out['fpr']['excluded'], 1)
        self.assertIsNone(out['recall']['cluster_ci'])
        self.assertIsNone(paired([1], [np.nan], [0], ['x'])['recall']['delta'])
        json.dumps(out, allow_nan=False)

    def test_cluster_bootstrap_and_zero_errors(self):
        ids = np.repeat(np.arange(20), 20)
        a, b = (ids < 10), np.zeros_like(ids)
        rec = paired(np.ones_like(ids), a, b, ids)['recall']
        self.assertEqual(rec['templates'], 20)
        lo, hi = rec['cluster_ci']
        self.assertLess(lo, .4)
        self.assertGreater(hi, .6)
        self.assertEqual(rec, paired(np.ones_like(ids), a, b, ids)['recall'])
        same = paired(b, b, b, ids)['fpr']
        self.assertGreater(same['exact_conservative'][1], 0.)
        self.assertIsNone(same['cluster_ci'])
        json.dumps(rec, allow_nan=False)

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(ValueError):
            summarize([1, 2], None, [0, 1])
        with self.assertRaises(ValueError):
            summarize([1], None, [.1])
        with self.assertRaises(ValueError):
            rank([0, 1], [0])
        with self.assertRaises(ValueError):
            paired([0], [0], [0], [])


if __name__ == '__main__':
    unittest.main()
