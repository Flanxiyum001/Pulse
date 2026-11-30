import json
import random
import tempfile
import unittest
from pathlib import Path

from research import dataset as ds
from research.evaluate import (choose_threshold, evaluate, regularity_score,
                               split_groups)
from research.recorder import WindowAggregator, write_summary


def fake_human_session(root, participant, seed, windows=6):
    """Test fixture only: irregular input standing in for a real recording."""
    rng = random.Random(seed)
    meta = ds._new_meta("human", participant, "test-pc", "fixture", "recorder")
    ds._write_meta(Path(root), meta)
    clock = ds._Clock()
    agg = WindowAggregator(clock)
    with (Path(root) / f"{meta.session_id}.jsonl").open("w") as f:
        for w in range(windows):
            t = w * 5000.0
            while t < (w + 1) * 5000 - 300:
                t += rng.expovariate(1 / 9)
                clock.t = t
                agg.on_mouse(rng.randint(-15, 15), rng.randint(-15, 15))
                if rng.random() < 0.03:
                    agg.on_key("k", True)
                    t += max(20.0, rng.gauss(95, 25))
                    clock.t = t
                    agg.on_key("k", False)
            clock.t = (w + 1) * 5000.0
            write_summary(f, agg.flush())


class DatasetTest(unittest.TestCase):
    def test_rejects_identifying_participant(self):
        for bad in ("alice", "alice#1234", "me@example.com", "P1"):
            with self.assertRaises(ValueError):
                ds._new_meta("human", bad, "pc", "ranked", "recorder")

    def test_synthetic_roundtrip(self):
        with tempfile.TemporaryDirectory() as root:
            ds.write_synthetic(root, "macro", seconds=20, seed=1)
            windows = ds.load_dataset(root)
            self.assertEqual(len(windows), 5)  # 4 full windows + final flush
            self.assertTrue(all(w.meta.label == "automated" for w in windows))
            self.assertGreater(windows[0].summary["motion"]["event_count"], 100)

    def test_record_writes_meta_only_on_success(self):
        with tempfile.TemporaryDirectory() as root:
            args = ds.main.__globals__["argparse"].Namespace(
                root=root, participant="P01", device="pc", condition="ranked",
                minutes=1, window=5.0)
            calls = []

            def fake_recorder(argv):
                calls.append(argv)
                Path(argv[1]).write_text("")
                return 0
            self.assertEqual(ds._cmd_record(args, fake_recorder), 0)
            self.assertEqual(len(list(Path(root).glob("*.meta.json"))), 1)
            self.assertIn("--minutes", calls[0])

            ds._cmd_record(args, lambda argv: 1)
            self.assertEqual(len(list(Path(root).glob("*.meta.json"))), 1)


class EvaluateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        for i in range(1, 7):
            fake_human_session(root, f"P0{i}", seed=i)
        for kind in ds.SYNTH_KINDS:
            ds.write_synthetic(root, kind, seconds=30, seed=7)
        self.windows = ds.load_dataset(root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_split_is_by_participant(self):
        calib, test = split_groups(self.windows)
        a = {w.meta.participant for w in calib}
        b = {w.meta.participant for w in test}
        self.assertFalse(a & b)
        for part in (calib, test):
            self.assertEqual({w.meta.label for w in part}, {"human", "automated"})

    def test_report(self):
        report = evaluate(self.windows, lambda _: regularity_score, target_far=0.0)
        test = report["test"]
        for key in ("far", "frr", "worst_participant_frr", "far_by_kind"):
            self.assertIn(key, test)
        self.assertLessEqual(report["calibration"]["far"], 0.0)
        self.assertIsNotNone(test["human"]["coverage"])
        json.dumps(report)

    def test_macro_scores_low(self):
        macro = [w for w in self.windows if w.meta.condition == "macro"]
        human = [w for w in self.windows if w.meta.label == "human"]
        mx = max(s for s in map(lambda w: regularity_score(w.summary), macro) if s is not None)
        hn = min(s for s in map(lambda w: regularity_score(w.summary), human) if s is not None)
        self.assertLess(mx, hn)

    def test_injected_scores_zero(self):
        self.assertEqual(regularity_score({"injected_count": 3}), 0.0)

    def test_threshold_needs_bots(self):
        with self.assertRaises(ValueError):
            choose_threshold([], 0.01)


if __name__ == "__main__":
    unittest.main()
