import unittest
from research.features import Motion, summarize_motion


class MotionFeaturesTest(unittest.TestCase):
    def test_empty_window(self):
        result = summarize_motion([])
        self.assertEqual(result["event_count"], 0)
        self.assertIsNone(result["interval_mean_ms"])
        self.assertIsNone(result["motion_mean"])

    def test_known_intervals(self):
        result = summarize_motion([
            Motion(0, 3, 4), Motion(10, 0, 5), Motion(30, 0, 5)
        ])
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["duration_ms"], 30)
        self.assertEqual(result["interval_mean_ms"], 15)
        self.assertEqual(result["interval_std_ms"], 5)
        self.assertEqual(result["motion_mean"], 5)

    def test_duplicate_timestamps(self):
        result = summarize_motion([Motion(0, 1, 1), Motion(0, 1, 1)])
        self.assertEqual(result["zero_interval_count"], 1)

    def test_out_of_order(self):
        with self.assertRaises(ValueError):
            summarize_motion([Motion(2, 0, 0), Motion(1, 0, 0)])

    def test_nonfinite(self):
        with self.assertRaises(ValueError):
            summarize_motion([Motion(0, float("nan"), 0)])


if __name__ == "__main__":
    unittest.main()
