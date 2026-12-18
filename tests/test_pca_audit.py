from math import log1p, sqrt
import unittest
from src.mitm_ids.pca_audit import analyze, fit_initial, project, summarize, vectors


class PCA(unittest.TestCase):
    def test_sign_and_reconstruction(self):
        for pairs, sign in [([(0, 0), (1, 1), (3, 3)], 1),
                            ([(0, 3), (1, 1), (3, 0)], -1)]:
            fit = fit_initial(pairs)
            self.assertEqual(fit["sign"], sign)
            self.assertAlmostEqual(fit["pc1_fraction"], 1)
            u, v = project((2, 5), fit)
            a, b = (u+v)/sqrt(2), sign*(u-v)/sqrt(2)
            for j, val in enumerate((a,b)):
                self.assertAlmostEqual(val*fit["sd"][j]+fit["mean"][j], log1p((2,5)[j]))
            self.assertAlmostEqual((a-u/sqrt(2))**2+(b-sign*u/sqrt(2))**2, v*v)

    def test_degenerate(self):
        for pairs in [[], [(0, 1)], [(0, 1), (0, 2)], [(0,0), (1,0), (0,1), (1,1)]]:
            with self.assertRaises(ValueError):
                fit_initial(pairs)

    def test_edges_and_ties(self):
        data = [(59,"0"), (60,"0"), (64,"1"), (65,"1"), (65,"1"), (70,"1")]
        self.assertEqual(vectors(data, "dns", 0, 70), [(65,(1,1))]*2)
        self.assertEqual(vectors(data, "dns", 60, 71), [])

    def test_strict_cutoff(self):
        fit = fit_initial([(0,0), (1,1)])
        self.assertEqual(summarize([(0,(0,0)), (1,(2,2))],fit)["above_q95"], 0)

    def test_future_invariance(self):
        data = [(65,"1"), (66,"0"), (67,"1"), (441,"1"), (566,"1")]
        base = analyze(data, "dns")
        more = analyze(data+[(567,"1")]*100, "dns")
        self.assertEqual(base["fit"], more["fit"])
        self.assertEqual(base["blocks"][:2], more["blocks"][:2])

    def test_repeated_answers_preserve_single_second_sensitivity(self):
        data = [(65,"1"), (66,"0"), (67,"1"), (441,"1"), (566,"1")]
        base = analyze(data, "dns")
        more = analyze(data+[(566,"1")]*100, "dns")
        self.assertEqual(base["sensibilidade_por_segundo"], more["sensibilidade_por_segundo"])
        self.assertEqual(more["blocks"][-1]["responses"], 101)

