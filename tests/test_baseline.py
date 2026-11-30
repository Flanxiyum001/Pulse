import random
import unittest
from research.baseline import regularity_flags
from research.features import Motion, summarize_motion


class BaselineTest(unittest.TestCase):
    def test_insufficient(self):
        self.assertEqual(regularity_flags()["status"], "insufficient_data")

    def test_macro_flagged(self):
        macro = summarize_motion(Motion(i * 8, 3, 4) for i in range(50))
        r = regularity_flags(motion=macro)
        self.assertEqual(r["status"], "regular")
        self.assertIn("motion_intervals_near_constant", r["reasons"])

    def test_jittered_not_flagged(self):
        rng = random.Random(1)
        t, events = 0.0, []
        for _ in range(50):
            t += rng.uniform(4, 16)
            events.append(Motion(t, rng.gauss(0, 3), rng.gauss(0, 3)))
        self.assertEqual(regularity_flags(motion=summarize_motion(events))["status"],
                         "no_flags")


if __name__ == "__main__":
    unittest.main()
