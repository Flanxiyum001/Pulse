import unittest
from pulse.behavior import Model, evaluate, split, train, vector


def window(label, rate=0):
    varied = label == "human"
    mouse, keys = 30+rate, 8
    return {"window_ms": 1000, "mouse_events": mouse, "key_press_events": keys,
            "mouse_interval_ms": {"count": mouse-1, "mean": 20, "std": 9 if varied else 0.1},
            "key_press_interval_ms": {"count": keys-1, "mean": 100, "std": 30 if varied else 0.1},
            "cursor_step_px": {"count": mouse-1, "mean": 5, "std": 3 if varied else 0.1}}


def row(label, group, rate=0):
    return {"label": label, "group": group, "consent": True,
            "window": window(label, rate)}


class BehaviorTests(unittest.TestCase):
    def setUp(self):
        self.rows = [row(label, group, i) for label in ("human", "script")
                     for i, group in enumerate(("a", "b", "c"))]
        self.training, self.testing = split(self.rows, ["c"])
        self.model = train(self.training)

    def test_group_separation(self):
        self.assertEqual({r["group"] for r in self.training}, {"a", "b"})
        self.assertEqual({r["group"] for r in self.testing}, {"c"})

    def test_synthetic_patterns(self):
        for label in ("human", "script"):
            self.assertEqual(self.model.predict(window(label))["label"], label+"_like")

    def test_idle_abstains(self):
        w = window("human")
        w["key_press_events"] = 0
        self.assertIsNone(vector(w))
        self.assertEqual(self.model.predict(w)["reason"], "insufficient_signal")

    def test_model_round_trip(self):
        self.assertEqual(Model.from_dict(self.model.to_dict()), self.model)

    def test_bad_model(self):
        data = self.model.to_dict()
        data["scale"][0] = 0
        with self.assertRaises(ValueError):
            Model.from_dict(data)

    def test_consent_required(self):
        r = row("human", "x")
        r["consent"] = False
        with self.assertRaises(ValueError):
            train(self.training+[r])

    def test_invalid_count(self):
        w = window("human")
        w["mouse_interval_ms"]["count"] = 1
        with self.assertRaises(ValueError):
            vector(w)

    def test_out_of_distribution(self):
        w = window("human", 10000)
        self.assertEqual(self.model.predict(w)["reason"], "out_of_distribution")

    def test_tie_abstains(self):
        v = vector(window("human"))
        model = Model((1,)*len(v), v, v)
        self.assertEqual(model.predict(window("human"))["reason"], "ambiguous")

    def test_evaluation(self):
        report = evaluate(self.model, self.testing)
        self.assertEqual(report["coverage"], 1)
        self.assertEqual(report["decided_accuracy"], 1)

    def test_replay_limit(self):
        # Identical features are indistinguishable, regardless of provenance.
        r = row("script", "c")
        r["window"] = window("human")
        report = evaluate(self.model, [row("human", "c"), r])
        self.assertEqual(report["script_false_accept_rate"], 1)

    def test_missing_group(self):
        with self.assertRaises(ValueError):
            split(self.rows, ["missing"])

    def test_unknown_fields_rejected(self):
        r = row("human", "x")
        r["window"]["raw_keys"] = ["test"]
        with self.assertRaises(ValueError):
            train(self.training+[r])


if __name__ == "__main__":
    unittest.main()
