import json
import random
import tempfile
import unittest
from pathlib import Path

from pulse import dataset as ds
from pulse.evaluate import (choose_threshold, evaluate, regularity_score,
                               split_groups)
from pulse.recorder import WindowAggregator, write_summary


def _human_events(rng, duration_ms):
    """Rough human motor model: bell-shaped strokes, overshoot + correction,
    ~10 Hz tremor, irregular sampling and occasional typing."""
    t = 0.0
    while t < duration_ms:
        tx, ty = rng.uniform(-250, 250), rng.uniform(-250, 250)
        dur = rng.uniform(150, 450)
        parts = [(1.0 + rng.gauss(0.06, 0.04), dur)]
        parts.append((-(parts[0][0] - 1.0) + rng.gauss(0, 0.02), dur * 0.35))
        for scale, d in parts:
            elapsed, prev = 0.0, 0.0
            while elapsed < d:
                step = max(1.0, rng.gauss(8, 2.5))
                elapsed = min(d, elapsed + step)
                tau = elapsed / d
                pos = 10 * tau ** 3 - 15 * tau ** 4 + 6 * tau ** 5
                frac, prev = pos - prev, pos
                t += step
                tremor = 0.8 * __import__("math").sin(t / 16)
                yield t, "mouse", (round(tx * scale * frac + tremor + rng.gauss(0, .5)),
                                   round(ty * scale * frac - tremor + rng.gauss(0, .5)))
            t += rng.uniform(15, 50)
        if rng.random() < 0.3:
            dwell = max(25.0, rng.gauss(100, 30))
            yield t, "down", None
            t += dwell
            yield t, "up", None
        t += rng.expovariate(1 / 250)


def fake_human_session(root, participant, seed, windows=6):
    """Test fixture only: a simulated player standing in for a recording."""
    rng = random.Random(seed)
    meta = ds._new_meta("human", participant, "test-pc", "fixture", "recorder",
                        consent=True)
    ds._write_meta(Path(root), meta)
    clock = ds._Clock()
    agg = WindowAggregator(clock)
    boundary = 5000.0
    with (Path(root) / f"{meta.session_id}.jsonl").open("w") as f:
        for t, kind, args in _human_events(rng, windows * 5000.0):
            while t >= boundary:
                clock.t = boundary
                write_summary(f, agg.flush())
                boundary += 5000.0
            clock.t = t
            if kind == "mouse":
                agg.on_mouse(*args)
            else:
                agg.on_key("k", kind == "down")


class DatasetTest(unittest.TestCase):
    def test_rejects_identifying_participant(self):
        for bad in ("alice", "alice#1234", "me@example.com", "P1"):
            with self.assertRaises(ValueError):
                ds._new_meta("human", bad, "pc", "ranked", "recorder", consent=True)

    def test_human_session_requires_consent(self):
        with self.assertRaises(ValueError):
            ds._new_meta("human", "P01", "pc", "ranked", "recorder")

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
