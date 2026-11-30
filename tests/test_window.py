import unittest
from pulse.window import Window


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


class WindowTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.window = Window(self.clock)

    def test_no_consent(self):
        with self.assertRaises(ValueError):
            self.window.start()
        self.window.key_press()
        self.window.mouse_move(4, 5)
        self.assertIsNone(self.window.snapshot())

    def test_key_timing_and_reset(self):
        self.window.start(consent=True)
        self.window.key_press()
        self.clock.now = 0.01
        self.window.key_press()
        self.clock.now = 0.03
        self.window.key_press()
        self.clock.now = 1
        result = self.window.snapshot()
        self.assertEqual(result["key_press_events"], 3)
        self.assertAlmostEqual(result["key_press_interval_ms"]["mean"], 15)
        self.assertAlmostEqual(result["key_press_interval_ms"]["std"], 5)
        self.assertEqual(result["window_ms"], 1000)
        self.window.key_press()
        self.assertIsNone(self.window.snapshot()["key_press_interval_ms"]["mean"])

    def test_mouse_motion(self):
        self.window.start(consent=True)
        self.window.mouse_move(2, 3)
        self.clock.now = 0.02
        self.window.mouse_move(5, 7)
        result = self.window.snapshot()
        self.assertEqual(result["mouse_events"], 2)
        self.assertEqual(result["cursor_step_px"]["mean"], 5)
        self.assertAlmostEqual(result["mouse_interval_ms"]["mean"], 20)

    def test_stop_clears_and_disables(self):
        self.window.start(consent=True)
        self.window.mouse_move(1, 2)
        self.window.key_press()
        self.window.stop()
        self.window.key_press()
        self.assertIsNone(self.window.snapshot())
        self.window.start(consent=True)
        result = self.window.snapshot()
        self.assertEqual(result["key_press_events"], 0)
        self.assertEqual(result["mouse_events"], 0)

    def test_empty_window_and_duplicate_start(self):
        self.window.start(consent=True)
        with self.assertRaises(ValueError):
            self.window.start(consent=True)
        result = self.window.snapshot()
        self.assertEqual(result["mouse_events"], 0)
        self.assertIsNone(result["cursor_step_px"]["std"])

    def test_snapshot_contains_aggregates_only(self):
        self.window.start(consent=True)
        self.window.mouse_move(123, 456)
        self.window.key_press()
        self.assertEqual(set(self.window.snapshot()), {
            "window_ms", "mouse_events", "key_press_events",
            "mouse_interval_ms", "key_press_interval_ms", "cursor_step_px",
        })


if __name__ == "__main__":
    unittest.main()
