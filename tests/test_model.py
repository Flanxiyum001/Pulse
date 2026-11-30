import tempfile
import unittest
from pathlib import Path

from research import dataset as ds
from research.evaluate import evaluate, SCORERS
from research.model import (LogisticModel, extract_features, load, save,
                            train)
from tests.test_dataset_eval import fake_human_session


class ModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = cls.tmp.name
        for i in range(1, 9):
            fake_human_session(root, f"P0{i}", seed=i)
        for kind in ds.SYNTH_KINDS:
            for seed in range(3):
                ds.write_synthetic(root, kind, seconds=30, seed=seed)
        cls.windows = ds.load_dataset(root)
        cls.model = train(cls.windows, epochs=60)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_features_mark_missing(self):
        f = extract_features({"motion": {"event_count": 0}, "keys": {}, "window_s": 5})
        self.assertEqual(f["dwell_cv_missing"], 1.0)
        self.assertEqual(f["dwell_cv"], 0.0)

    def test_separates_training_data(self):
        def mean_score(label):
            s = [self.model(w.summary) for w in self.windows if w.meta.label == label]
            s = [x for x in s if x is not None]
            return sum(s) / len(s)
        self.assertGreater(mean_score("human"), 0.8)
        self.assertLess(mean_score("automated"), 0.2)

    def test_abstains_and_rejects_injected(self):
        self.assertIsNone(self.model({"motion": {"event_count": 3}, "keys": {}}))
        self.assertEqual(self.model({"injected_count": 1}), 0.0)

    def test_save_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.json"
            save(self.model, path)
            again = load(path)
        w = self.windows[0].summary
        self.assertAlmostEqual(again(w), self.model(w))
        self.assertTrue(again.explain(w))

    def test_rejects_bad_model_file(self):
        with self.assertRaises(ValueError):
            LogisticModel.from_dict({"version": 99})

    def test_needs_both_labels(self):
        humans = [w for w in self.windows if w.meta.label == "human"]
        with self.assertRaises(ValueError):
            train(humans)

    def test_held_out_evaluation(self):
        r = evaluate(self.windows, SCORERS["logistic"], target_far=0.05,
                     trainable=True)
        self.assertGreater(r["trained_on_windows"], 0)
        train_people = set(r["calibration_participants"])
        self.assertFalse(train_people & set(r["test_participants"]))
        self.assertIn("far_by_kind", r["test"])


if __name__ == "__main__":
    unittest.main()
