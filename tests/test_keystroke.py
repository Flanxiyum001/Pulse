import unittest
from research.keystroke import KeyEvent as K, summarize_keystrokes


class KeystrokeFeaturesTest(unittest.TestCase):
    def test_empty(self):
        r = summarize_keystrokes([])
        self.assertEqual(r["keystroke_count"], 0)
        self.assertIsNone(r["dwell_mean_ms"])

    def test_sequential_typing(self):
        r = summarize_keystrokes([
            K(0, 1, True), K(100, 1, False),
            K(150, 2, True), K(230, 2, False),
            K(300, 1, True), K(390, 1, False),
        ])
        self.assertEqual(r["keystroke_count"], 3)
        self.assertEqual(r["dwell_mean_ms"], 90)
        self.assertEqual(r["flight_mean_ms"], 60)  # 50 and 70
        self.assertEqual(r["rollover_count"], 0)

    def test_rollover(self):
        r = summarize_keystrokes([
            K(0, 1, True), K(50, 2, True), K(80, 1, False), K(120, 2, False),
        ])
        self.assertEqual(r["rollover_count"], 1)
        self.assertEqual(r["keystroke_count"], 2)
        self.assertIsNone(r["flight_mean_ms"])

    def test_unpaired(self):
        r = summarize_keystrokes([K(0, 1, True), K(10, 1, True), K(20, 2, False)])
        self.assertEqual(r["unpaired_count"], 3)  # repeat, stray up, never released

    def test_out_of_order(self):
        with self.assertRaises(ValueError):
            summarize_keystrokes([K(5, 1, True), K(1, 1, False)])


if __name__ == "__main__":
    unittest.main()
