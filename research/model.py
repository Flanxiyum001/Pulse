"""Trainable human-likeness model: L2-regularized logistic regression.

Dependency-free and inspectable: every feature has one weight, and
``explain`` shows what pushed a window's score up or down.

Limits to keep in mind:
  - Trained only against the bot styles in the dataset; a new style of
    automation can look nothing like them. Evaluate with bot kinds held out.
  - The score is evidence for review, not a verdict about a person.

Usage:
    python -m research.model train --root data --out model.json
    python -m research.evaluate --scorer logistic --target-far 0.01
"""
import argparse
import json
import math
import random
import sys
from pathlib import Path
from typing import Mapping, Sequence

from research.dataset import Window, load_dataset

MIN_MOTION_EVENTS = 20
MIN_KEYSTROKES = 5
MIN_KEYS_FOR_CV = 4  # variation of 1-3 samples is noise
MIN_SPREAD = 0.05  # floor so rare-but-normal values are not "extreme"
MODEL_VERSION = 3


def _cv(mean, std) -> float | None:
    if mean is None or std is None or mean <= 0:
        return None
    return std / mean


def _log(x) -> float | None:
    return None if x is None or x <= 0 else math.log(x)


def has_enough_data(summary: Mapping) -> bool:
    m, k = summary.get("motion") or {}, summary.get("keys") or {}
    return ((m.get("event_count") or 0) >= MIN_MOTION_EVENTS
            or (k.get("keystroke_count") or 0) >= MIN_KEYSTROKES)


def extract_features(summary: Mapping) -> dict[str, float]:
    """Map a window summary to named numeric features.

    Missing signals become 0 plus a ``*_missing`` indicator so the model can
    tell "no typing" apart from "typing with zero variation".
    """
    m, k = summary.get("motion") or {}, summary.get("keys") or {}
    path = summary.get("path") or {}
    window_s = max(float(summary.get("window_s") or 0), 1e-3)
    n_motion = m.get("event_count") or 0
    n_keys = k.get("keystroke_count") or 0
    raw = {
        "motion_rate_log": _log(n_motion / window_s) if n_motion else None,
        "interval_mean_log": _log(m.get("interval_mean_ms")),
        "interval_cv": _cv(m.get("interval_mean_ms"), m.get("interval_std_ms")),
        "step_mean_log": _log(m.get("motion_mean")),
        "step_cv": _cv(m.get("motion_mean"), m.get("motion_std")),
        "zero_interval_frac": ((m.get("zero_interval_count") or 0) / n_motion
                               if n_motion else None),
        "dwell_mean_log": _log(k.get("dwell_mean_ms")),
        "dwell_cv": (_cv(k.get("dwell_mean_ms"), k.get("dwell_std_ms"))
                     if n_keys >= MIN_KEYS_FOR_CV else None),
        "flight_mean_log": _log(k.get("flight_mean_ms")),
        "flight_cv": (_cv(k.get("flight_mean_ms"), k.get("flight_std_ms"))
                      if n_keys >= MIN_KEYS_FOR_CV + 1 else None),
        "rollover_frac": (k.get("rollover_count") or 0) / n_keys if n_keys else None,
        "unpaired_frac": ((k.get("unpaired_count") or 0) / (n_keys + 1)),
        "velocity_autocorr": path.get("velocity_autocorr"),
        "turn_angle_mean": path.get("turn_angle_mean"),
        "peak_position_mean": path.get("peak_position_mean"),
        "end_speed_ratio": path.get("end_speed_ratio"),
        "submovements_per_stroke": path.get("submovements_per_stroke"),
    }
    feats: dict[str, float] = {"injected": 1.0 if summary.get("injected_count") else 0.0}
    for name, value in raw.items():
        missing = value is None or not math.isfinite(value)
        feats[name] = 0.0 if missing else float(value)
        feats[name + "_missing"] = 1.0 if missing else 0.0
    return feats


def _median(sorted_vals: list[float]) -> float:
    n = len(sorted_vals)
    mid = n // 2
    return sorted_vals[mid] if n % 2 else (sorted_vals[mid - 1] + sorted_vals[mid]) / 2


def _deviations(f: Mapping[str, float], names: list[str], centers: list[float],
                scales: list[float], cap: float = 20.0) -> list[float]:
    """Robust distance of each feature from the human center (capped)."""
    return [min(abs(f.get(n, 0.0) - c) / s, cap)
            for n, c, s in zip(names, centers, scales)]


class LogisticModel:
    """Logistic regression over *distance from typical human values*.

    Each feature becomes |x - human median| / human spread, so the model can
    penalize input that is unusual in either direction (too smooth or too
    noisy). A plain linear model on raw values can't: bots that are smoother
    than people teach it "less smooth = more human", and random-noise bots
    then look extremely human.
    """

    def __init__(self, names: list[str], centers: list[float], scales: list[float],
                 weights: list[float], bias: float):
        self.names, self.centers, self.scales = names, centers, scales
        self.weights, self.bias = weights, bias

    def _vector(self, summary: Mapping) -> list[float]:
        return _deviations(extract_features(summary), self.names,
                           self.centers, self.scales)

    def probability(self, summary: Mapping) -> float:
        z = self.bias + sum(w * x for w, x in zip(self.weights, self._vector(summary)))
        return 1 / (1 + math.exp(-max(-60.0, min(60.0, z))))

    def score(self, summary: Mapping) -> float | None:
        """Human-likeness in [0, 1]; None (abstain) when input is too sparse."""
        if summary.get("injected_count"):
            return 0.0
        if not has_enough_data(summary):
            return None
        return self.probability(summary)

    __call__ = score

    def explain(self, summary: Mapping, top: int = 5) -> list[tuple[str, float]]:
        """Largest per-feature contributions to the log-odds for one window."""
        parts = [(n, w * x) for n, w, x in
                 zip(self.names, self.weights, self._vector(summary))]
        return sorted(parts, key=lambda p: -abs(p[1]))[:top]

    def to_dict(self) -> dict:
        return {"version": MODEL_VERSION, "type": "logistic", "names": self.names,
                "centers": self.centers, "scales": self.scales,
                "weights": self.weights, "bias": self.bias}

    @classmethod
    def from_dict(cls, d: Mapping) -> "LogisticModel":
        if d.get("version") != MODEL_VERSION or d.get("type") != "logistic":
            raise ValueError("unsupported model file")
        return cls(list(d["names"]), list(d["centers"]), list(d["scales"]),
                   list(d["weights"]), float(d["bias"]))


def train(windows: Sequence[Window], l2: float = 0.01, epochs: int = 300,
          lr: float = 0.1, seed: int = 0) -> LogisticModel:
    """Fit on windows with enough data. Classes are weighted to balance."""
    rows = [(extract_features(w.summary), 1.0 if w.meta.label == "human" else 0.0)
            for w in windows
            if has_enough_data(w.summary) and not w.summary.get("injected_count")]
    labels = {y for _, y in rows}
    if labels != {0.0, 1.0}:
        raise ValueError("training needs scored human and automated windows")
    names = sorted(rows[0][0])
    humans = [f for f, y in rows if y == 1.0]
    centers, scales = [], []
    for n in names:
        col = sorted(f[n] for f in humans)
        center = _median(col)
        mad = _median(sorted(abs(v - center) for v in col))
        spread = max(1.4826 * mad, 0.1 * abs(center), MIN_SPREAD)
        centers.append(center)
        scales.append(spread)
    X = [_deviations(f, names, centers, scales) for f, _ in rows]
    Y = [y for _, y in rows]
    n_pos = sum(Y)
    class_w = {1.0: len(Y) / (2 * n_pos), 0.0: len(Y) / (2 * (len(Y) - n_pos))}

    rng = random.Random(seed)
    order = list(range(len(X)))
    w = [0.0] * len(names)
    b = 0.0
    for epoch in range(epochs):
        rng.shuffle(order)
        step = lr / (1 + epoch / 50)
        for i in order:
            x, y = X[i], Y[i]
            z = max(-60.0, min(60.0, b + sum(wi * xi for wi, xi in zip(w, x))))
            g = (1 / (1 + math.exp(-z)) - y) * class_w[y]
            for j in range(len(w)):
                # Constraint: distance from typical human input may only
                # *lower* the human score, never raise it.
                w[j] = min(0.0, w[j] - step * (g * x[j] + l2 * w[j]))
            b -= step * g
    return LogisticModel(names, centers, scales, w, b)


class HybridScorer:
    """Hard rule first, model second.

    Any window the regularity baseline flags as machine-regular scores 0,
    whatever the model says, so a model that never saw fixed-delay macros
    cannot wave them through.
    """

    # Robust deviations beyond this on any measured feature are "far outside
    # anything seen from people in training", independent of which bots the
    # model saw. Tune against real human FRR before relying on it.
    NOVELTY_LIMIT = 8.0

    def __init__(self, model: LogisticModel, novelty_limit: float | None = None):
        self.model = model
        self.limit = self.NOVELTY_LIMIT if novelty_limit is None else novelty_limit

    def atypical_features(self, summary: Mapping) -> list[str]:
        f = extract_features(summary)
        devs = _deviations(f, self.model.names, self.model.centers,
                           self.model.scales)
        return [n for n, d in zip(self.model.names, devs)
                if d >= self.limit and not n.endswith("_missing")
                and n != "injected" and not f.get(n + "_missing")]

    def __call__(self, summary: Mapping) -> float | None:
        from research.baseline import regularity_flags
        if summary.get("injected_count"):
            return 0.0
        flags = regularity_flags(motion=summary.get("motion"),
                                 keys=summary.get("keys"))
        if flags["status"] == "regular":
            return 0.0
        score = self.model(summary)
        if score is not None and self.atypical_features(summary):
            return 0.0
        return score


def save(model: LogisticModel, path: str | Path) -> None:
    Path(path).write_text(json.dumps(model.to_dict(), indent=2), encoding="utf-8")


def load(path: str | Path) -> LogisticModel:
    return LogisticModel.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Train or inspect the Pulse model")
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("train", help="train on all data in a dataset")
    t.add_argument("--root", default="data")
    t.add_argument("--out", default="model.json")
    t.add_argument("--l2", type=float, default=0.01)
    t.add_argument("--epochs", type=int, default=300)
    i = sub.add_parser("inspect", help="print feature weights")
    i.add_argument("--model", default="model.json")
    args = p.parse_args(argv)
    try:
        if args.cmd == "train":
            model = train(load_dataset(args.root), l2=args.l2, epochs=args.epochs)
            save(model, args.out)
            print(f"Saved {args.out}. Measure it with: "
                  "python -m research.evaluate --scorer logistic")
        else:
            model = load(args.model)
            for n, wt in sorted(zip(model.names, model.weights), key=lambda p: -abs(p[1])):
                print(f"{n:24} {wt:+.3f}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
