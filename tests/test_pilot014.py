import unittest
try:
    import numpy as np
    import sklearn, lightgbm, xgboost
except ImportError as exc:
    raise unittest.SkipTest("Requires the isolated .venv for pilot 014") from exc

from src.mitm_ids.pilot_data import history, schema, VOLUME, KEY, EXCLUDED, LOCAL
from src.mitm_ids.pilot_fit import metrics, fit_block, scores, encode, learner, TABS
from src.mitm_ids import pilot_nets as nn


class Pilot(unittest.TestCase):
    def test_column(self):
        for p in LOCAL:
            names=KEY+VOLUME+LOCAL[p]+EXCLUDED[p]
            schema(p,names)
            for bad in ('classe_publicada','frame','fonte','hora'):
                with self.assertRaises(ValueError):
                    schema(p,names+(bad,))

    def test_past_only(self):
        a=np.zeros((623,2))
        a[15]=[1,2]
        a[64]=[3,4]
        b=history(a,65)
        np.testing.assert_equal(b[0],[1,2])
        np.testing.assert_equal(b[-1],[3,4])
        a[65:]=100
        np.testing.assert_equal(history(a,65),b)
        with self.assertRaises(ValueError):
            history(a,438)

    def test_gradients(self):
        r=np.random.default_rng(11)
        x=r.normal(size=(5,10,2))
        for name in ('lstm','cnn'):
            params=nn.init(name,42)
            args=x,np.array([0,1,1,0,1]),np.arange(1,6)
            _,g=nn.gradient(name,params,*args)
            for v,d in zip(params,g,strict=True):
                direction=r.normal(size=v.shape)
                orig=v.copy()
                v[:]=orig+1e-5*direction
                a=nn.gradient(name,params,*args)[0]
                v[:]=orig-1e-5*direction
                b=nn.gradient(name,params,*args)[0]
                v[:]=orig
                self.assertAlmostEqual((a-b)/2e-5,float((direction*d).sum()),places=6)

    def test_balanced_metrics(self):
        y=np.array([0,0,0,1])
        m=metrics(y,np.array([0,0,0,0]),y)
        self.assertEqual(m[:6],(3,0,1,0,.75,.5))
        self.assertIsNone(m[9])

    def test_missing_class(self):
        with self.assertRaises(ValueError):
            fit_block('dns',dict(y=np.zeros(20)))

    def test_future_label_invariance(self):
        rng=np.random.default_rng(14)
        def block():
            return dict(y=np.arange(40)%2, x=rng.integers(0,4,(40,4)),
                        seq=rng.integers(0,4,(40,10,2)))
        train,other=block(),block()
        ref=dict(mean=[0,0],sd=[1,1],sign=1,q95=1.)
        def trial():
            pack,loss,_=fit_block("arp",train)
            for trace in loss.values():
                self.assertLess(trace[-1],trace[0])
            for model in pack['models'].values():
                if hasattr(model,'get_params'):
                    encode({k:('NaN' if isinstance(v,float) and np.isnan(v) else v)
                            for k,v in model.get_params().items()})
            return pack['threshold'],scores(pack,other,ref)
        t,before=trial()
        other['y']=1-other['y']
        t2,after=trial()
        self.assertEqual(t,t2)
        self.assertEqual(len(before),51)
        for method in before:
            np.testing.assert_allclose(before[method],after[method],atol=1e-12,rtol=0)

