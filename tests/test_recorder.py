import io
import json
import unittest
from research.recorder import WindowAggregator, main, write_summary


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class AggregatorTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.agg = WindowAggregator(self.clock)

    def test_window_summary_and_reset(self):
        for i in range(5):
            self.clock.t = i * 10
            self.agg.on_mouse(1, 1)
        self.clock.t = 50
        self.agg.on_key("A", True)
        self.clock.t = 120
        self.agg.on_key("A", False)
        self.clock.t = 5000
        s = self.agg.flush()
        self.assertEqual(s["motion"]["event_count"], 5)
        self.assertEqual(s["keys"]["keystroke_count"], 1)
        self.assertEqual(s["keys"]["dwell_mean_ms"], 70)
        self.assertEqual(s["window_s"], 5.0)

        self.clock.t = 10000
        s2 = self.agg.flush()
        self.assertEqual(s2["motion"]["event_count"], 0)
        self.assertEqual(s2["window_start_s"], 5.0)

    def test_injected_and_absolute_excluded(self):
        self.agg.on_mouse(3, 3, injected=True)
        self.agg.on_key("A", True, injected=True)
        self.agg.on_mouse(500, 500, absolute=True)
        self.agg.on_mouse(0, 0)  # no movement
        s = self.agg.flush()
        self.assertEqual(s["injected_count"], 2)
        self.assertEqual(s["absolute_mouse_count"], 1)
        self.assertEqual(s["motion"]["event_count"], 0)
        self.assertEqual(s["keys"]["unpaired_count"], 0)

    def test_output_contains_no_key_identity(self):
        self.agg.on_key("SECRET_KEY_NAME", True)
        self.clock.t = 80
        self.agg.on_key("SECRET_KEY_NAME", False)
        buf = io.StringIO()
        write_summary(buf, self.agg.flush())
        line = buf.getvalue()
        self.assertNotIn("SECRET_KEY_NAME", line)
        self.assertEqual(json.loads(line)["keys"]["keystroke_count"], 1)

    def test_main_refuses_off_windows(self):
        import sys
        if sys.platform == "win32":
            self.skipTest("non-Windows behaviour")
        self.assertEqual(main(["--out", "unused.jsonl", "--yes"]), 2)


if __name__ == "__main__":
    unittest.main()
