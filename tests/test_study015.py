import unittest
try:
    import numpy as np
    import sklearn, lightgbm, xgboost
except ImportError as exc:
    raise unittest.SkipTest("Requires .venv for study 015") from exc
from src.mitm_ids.study015 import weights, cutoff, relative, raw, summary
from src.mitm_ids.pilot_data import history


class Sensitivity(unittest.TestCase):
    def test_burst(self):
        y=np.array([0,0,0,1])
        t=np.array([1,1,2,2])
        np.testing.assert_allclose(weights(y,t,'segundo'),[.5,.5,1,2])
        np.testing.assert_allclose(weights(y,t,'classe'),[2/3,2/3,2/3,2])
        np.testing.assert_allclose(weights(y,t,'uniforme'),[1,1,1,1])
        self.assertEqual(summary({'y':y,'time':t})['pico'],2)

    def test_empty_class(self):
        with self.assertRaises(ValueError):
            weights(np.zeros(4),np.arange(4),'classe')

    def test_cut_ties(self):
        y=np.array([0,0,1,1])
        s=np.array([.4,.8,.8,.9])
        self.assertEqual(cutoff(y,s),.8)
        self.assertEqual((s>cutoff(y,s)).tolist(),[False,False,False,True])

    def test_manual_history(self):
        seq=np.zeros((1,10,2))
        np.testing.assert_equal(relative(seq),np.zeros((1,8)))
        seq[0,0,0]=2
        seq[0,9,1]=3
        np.testing.assert_allclose(relative(seq)[0],[.75,.75,1/6,.1,.1,0,.75,.75+2/3])

    def test_no_future_or_target(self):
        counts=np.arange(1300).reshape(650,2)
        def view():
            return raw({'seq':history(counts,65)[None,:,:],'y':np.array([0])},'rel')
        baseline=view()
        counts[65:]=0
        np.testing.assert_equal(baseline,view())
        np.testing.assert_equal(baseline,raw({'seq':history(counts,65)[None,:,:],'y':[1]},'rel'))

    def test_training_only_standardization(self):
        from sklearn.preprocessing import StandardScaler
        train=np.arange(6).reshape(3,2)
        scale=StandardScaler().fit(train)
        saved=scale.transform(train)
        scale.transform(train+100)
        np.testing.assert_equal(saved,scale.transform(train))

