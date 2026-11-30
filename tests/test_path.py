import random
import unittest
from research.features import Motion, summarize_path
from research.model import HybridScorer, train
from tests.test_model import ModelTest


def stroke(t0, n=20, dx=0, dy=0):
    out, prev = [], 0.0
    for i in range(1, n + 1):
        tau = i / n
        pos = 10 * tau ** 3 - 15 * tau ** 4 + 6 * tau ** 5
        out.append(Motion(t0 + i * 8, round(200 * (pos - prev)) + dx, dy))
        prev = pos
    return out


class PathFeaturesTest(unittest.TestCase):
    def test_empty(self):
        p = summarize_path([])
        self.assertEqual(p["stroke_count"], 0)
        self.assertIsNone(p["velocity_autocorr"])

    def test_smooth_stroke_vs_random(self):
        smooth = summarize_path(stroke(0) + stroke(500))
        rng = random.Random(0)
        noise = summarize_path([Motion(i * 8, rng.randint(-5, 5), rng.randint(-5, 5))
                                for i in range(1, 200)])
        self.assertGreater(smooth["velocity_autocorr"], 0.5)
        self.assertLess(abs(noise["velocity_autocorr"]), 0.2)
        self.assertLess(smooth["turn_angle_mean"], noise["turn_angle_mean"])

    def test_bell_shaped_speed(self):
        p = summarize_path(stroke(0, n=30))
        self.assertEqual(p["stroke_count"], 1)
        self.assertLess(p["end_speed_ratio"], 0.5)
        self.assertTrue(0.2 < p["peak_position_mean"] < 0.8)

    def test_gap_splits_strokes(self):
        self.assertEqual(summarize_path(stroke(0) + stroke(1000))["stroke_count"], 2)


class HybridTest(unittest.TestCase):
    """Train without jitter bots; the hybrid must still catch them."""

    @classmethod
    def setUpClass(cls):
        ModelTest.setUpClass()
        cls.windows = ModelTest.windows
        seen = [w for w in cls.windows if w.meta.condition != "jitter"]
        cls.hybrid = HybridScorer(train(seen, epochs=60))

    @classmethod
    def tearDownClass(cls):
        ModelTest.tearDownClass()

    def rate(self, pred):
        s = [self.hybrid(w.summary) for w in self.windows if pred(w)]
        s = [x for x in s if x is not None]
        return sum(x > 0.5 for x in s) / len(s)

    def test_unseen_jitter_rejected(self):
        self.assertLess(self.rate(lambda w: w.meta.condition == "jitter"), 0.1)

    def test_macro_rejected_by_rule(self):
        self.assertEqual(self.rate(lambda w: w.meta.condition == "macro"), 0.0)

    def test_humans_mostly_accepted(self):
        self.assertGreater(self.rate(lambda w: w.meta.label == "human"), 0.8)


if __name__ == "__main__":
    unittest.main()
