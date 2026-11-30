"""Experimental aggregate classifier; no identity or human-proof claims."""
from dataclasses import dataclass
from math import isfinite, sqrt
from statistics import mean, pstdev

LABELS = ("human", "script")
FEATURES = ("mouse_hz", "mouse_gap_cv", "step_mean", "step_std",
            "key_hz", "key_gap_cv")
MARGIN = 0.20
MAX_DISTANCE = 3.0


def number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Expected numeric aggregate")
    if not isfinite(value) or value < 0 or value > 1e9:
        raise ValueError("Aggregate outside supported range")
    return float(value)


def vector(window):
    """Return None for sparse windows; reject malformed aggregates."""
    duration = number(window["window_ms"])
    mouse = number(window["mouse_events"])
    keys = number(window["key_press_events"])
    if not mouse.is_integer() or not keys.is_integer():
        raise ValueError("Event counts must be integers")
    if not 500 <= duration <= 2000 or mouse < 5 or keys < 3:
        return None

    def moments(name, expected):
        m = window[name]
        if number(m["count"]) != expected:
            raise ValueError("Inconsistent aggregate count")
        return number(m["mean"]), number(m["std"])

    mg, ms = moments("mouse_interval_ms", mouse - 1)
    kg, ks = moments("key_press_interval_ms", keys - 1)
    step, spread = moments("cursor_step_px", mouse - 1)
    if mg == 0 or kg == 0:
        return None
    return (1000 * mouse / duration, ms / mg, step, spread,
            1000 * keys / duration, ks / kg)


def distance(a, b, scale):
    return sqrt(mean(((x-y)/s)**2 for x,y,s in zip(a,b,scale)))


@dataclass(frozen=True)
class Model:
    scale: tuple
    human: tuple
    script: tuple

    def __post_init__(self):
        for values in (self.scale, self.human, self.script):
            if len(values) != len(FEATURES):
                raise ValueError("Wrong feature dimension")
            for value in values:
                number(value)
        if any(s <= 0 for s in self.scale):
            raise ValueError("Invalid model scale")

    def predict(self, window):
        v = vector(window)
        if v is None:
            return {"label": "uncertain", "reason": "insufficient_signal",
                    "separation": None}
        h = distance(v, self.human, self.scale)
        s = distance(v, self.script, self.scale)
        separation = abs(h-s) / (h+s) if h+s else 0.0
        if min(h,s) > MAX_DISTANCE:
            label, reason = "uncertain", "out_of_distribution"
        elif separation < MARGIN:
            label, reason = "uncertain", "ambiguous"
        else:
            label, reason = ("human_like" if h < s else "script_like"), "nearest_centroid"
        return {"label": label, "reason": reason,
                "separation": round(separation, 4)}

    def to_dict(self):
        return {"version": 1, "features": list(FEATURES),
                "scale": list(self.scale), "human": list(self.human),
                "script": list(self.script)}

    @classmethod
    def from_dict(cls, data):
        if data["version"] != 1 or data["features"] != list(FEATURES):
            raise ValueError("Unsupported model schema")
        return cls(tuple(data["scale"]), tuple(data["human"]), tuple(data["script"]))


def validate_row(row):
    if set(row) != {"consent", "group", "label", "window"}:
        raise ValueError("Unexpected dataset fields")
    if row["consent"] is not True or row["label"] not in LABELS:
        raise ValueError("Explicit consent and a valid label are required")
    group = row["group"]
    if not isinstance(group, str) or not group or len(group) > 64:
        raise ValueError("Invalid pseudonymous group")
    w = row["window"]
    if set(w) != {"window_ms", "mouse_events", "key_press_events",
                  "mouse_interval_ms", "key_press_interval_ms", "cursor_step_px"}:
        raise ValueError("Unexpected window fields")
    for name in ("mouse_interval_ms", "key_press_interval_ms", "cursor_step_px"):
        if set(w[name]) != {"count", "mean", "std"}:
            raise ValueError("Unexpected moment fields")
    return vector(w)


def train(rows):
    grouped = {label: {} for label in LABELS}
    for row in rows:
        v = validate_row(row)
        if v is not None:
            grouped[row["label"]].setdefault(row["group"], []).append(v)
    # Equal weight per group, so long sessions cannot dominate the model.
    centers = {}
    all_centers = []
    for label, groups in grouped.items():
        if len(groups) < 2:
            raise ValueError("Need at least two eligible training groups per class")
        g = [tuple(mean(col) for col in zip(*vs)) for vs in groups.values()]
        centers[label] = tuple(mean(col) for col in zip(*g))
        all_centers.extend(g)
    scale = tuple(max(pstdev(col), 0.01) for col in zip(*all_centers))
    return Model(scale, centers["human"], centers["script"])


def evaluate(model, rows):
    counts = {label: {k: 0 for k in ("human_like", "script_like", "uncertain")}
              for label in LABELS}
    for row in rows:
        validate_row(row)
        counts[row["label"]][model.predict(row["window"])["label"]] += 1
    human, script = counts["human"], counts["script"]
    n_h, n_s = sum(human.values()), sum(script.values())
    if not n_h or not n_s:
        raise ValueError("Holdout must contain both labels")
    n = n_h + n_s
    decided = n - human["uncertain"] - script["uncertain"]
    return {"confusion": counts, "coverage": decided/n,
            "script_false_accept_rate": script["human_like"]/n_s,
            "human_false_reject_rate": human["script_like"]/n_h,
            "human_abstention_rate": human["uncertain"]/n_h,
            "script_abstention_rate": script["uncertain"]/n_s,
            "decided_accuracy": (human["human_like"]+script["script_like"])/decided
            if decided else None}


def split(rows, holdout_groups):
    if not holdout_groups:
        raise ValueError("Specify holdout groups explicitly")
    for row in rows:
        validate_row(row)
    observed = {row["group"] for row in rows}
    if not set(holdout_groups) <= observed:
        raise ValueError("Unknown holdout group")
    train_rows = [row for row in rows if row["group"] not in holdout_groups]
    test_rows = [row for row in rows if row["group"] in holdout_groups]
    return train_rows, test_rows
