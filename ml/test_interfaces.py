import unittest
import numpy as np
import embedding, page, fusion


class Interfaces(unittest.TestCase):
    def test_closed_before_loading(self):
        with self.assertRaises(PermissionError):
            embedding.embedding()

    def test_feature_order(self):
        arr = dict(v6=[.5], v4=[.8], gte=np.zeros((1,384)), context=np.zeros((1,35)))
        row = page.joint(arr)
        self.assertEqual(row.shape,(1,422))
        np.testing.assert_allclose(row[0,:3],[0,np.log(4),1])
        arr['v4']=[np.nan]
        with self.assertRaises(ValueError):
            page.joint(arr)

    def test_missing_margin_does_not_vote(self):
        x = fusion.margins({'C1':[np.nan], 'F-tree':[0]})
        self.assertTrue(np.isnan(fusion.predict({},x)[0]))
        with self.assertRaises(ValueError):
            fusion.margins({'C1':[], 'F-tree':[1]})
