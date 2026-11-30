"""Evaluate window scorers on held-out participants.

A *scorer* maps one window summary to a human-likeness score (higher = more
consistent with live physical input) or ``None`` to abstain (not enough
data). Abstentions are reported as coverage, never silently dropped.

Protocol:
  1. Split participants (not windows) into calibration and test groups, so
     no person appears in both. Synthetic sessions are split by kind.
  2. Pick the threshold on calibration data to hit a target false
     acceptance rate (automated windows accepted as human).
  3. Report FAR, FRR, coverage and the worst single participant's FRR on
     the test group. Small samples make these numbers noisy - report counts.

Usage:
    python -m research.evaluate --root data --target-far 0.01
"""
import argparse
import hashlib
import json
import sys
from typing import Callable, Mapping, Sequence

from research.dataset import Window, load_dataset

Scorer = Callable[[Mapping], float | None]


def _cv(mean, std) -> float | None:
    if mean is None or std is None or mean <= 0:
        return None
    return std / mean


def regularity_score(summary: Mapping, min_events: int = 20) -> float | None:
    """Baseline: the lowest coefficient of variation across timing signals.

    Machine-regular input has near-zero variation. A jittered bot defeats
    this easily; it is a floor to beat, not a detector.
    """
    if summary.get("injected_count", 0):
        return 0.0
    m, k = summary.get("motion") or {}, summary.get("keys") or {}
    cvs = []
    if (m.get("event_count") or 0) >= min_events:
        cvs += [_cv(m.get("interval_mean_ms"), m.get("interval_std_ms")),
                _cv(m.get("motion_mean"), m.get("motion_std"))]
    if (k.get("keystroke_count") or 0) >= min_events // 4:
        cvs += [_cv(k.get("dwell_mean_ms"), k.get("dwell_std_ms")),
                _cv(k.get("flight_mean_ms"), k.get("flight_std_ms"))]
    cvs = [c for c in cvs if c is not None]
    return min(cvs) if cvs else None


def _fit_logistic(train_windows: Sequence[Window]) -> Scorer:
    from research.model import train
    return train(train_windows)


def _fit_hybrid(train_windows: Sequence[Window]) -> Scorer:
    from research.model import HybridScorer, train
    return HybridScorer(train(train_windows))


# Each entry fits a scorer on training windows (or ignores them).
SCORERS: dict[str, Callable[[Sequence[Window]], Scorer]] = {
    "regularity": lambda _windows: regularity_score,
    "logistic": _fit_logistic,
    "hybrid": _fit_hybrid,
}
TRAINABLE = {"logistic", "hybrid"}


def by_participant(w: Window) -> str:
    return w.meta.participant


def by_participant_or_bot_session(w: Window) -> str:
    """Humans grouped by person; bots by session (used for inner splits)."""
    return w.meta.participant if w.meta.label == "human" else w.meta.session_id


def split_groups(windows: Sequence[Window], test_fraction: float = 0.5,
                 salt: str = "pulse", group_of: Callable[[Window], str] = by_participant
                 ) -> tuple[list[Window], list[Window]]:
    """Deterministically assign whole groups (participants) to one side."""
    def is_test(group: str) -> bool:
        h = hashlib.sha256(f"{salt}:{group}".encode()).digest()
        return h[0] / 256 < test_fraction

    groups = sorted({group_of(w) for w in windows})
    test_groups = {g for g in groups if is_test(g)}
    # Guarantee both splits contain each label when possible.
    for label in ("human", "automated"):
        labeled = sorted({group_of(w) for w in windows if w.meta.label == label})
        if len(labeled) >= 2:
            if not test_groups & set(labeled):
                test_groups.add(labeled[0])
            if set(labeled) <= test_groups:
                test_groups.discard(labeled[-1])
    calib = [w for w in windows if group_of(w) not in test_groups]
    test = [w for w in windows if group_of(w) in test_groups]
    return calib, test


def _scored(windows: Sequence[Window], scorer: Scorer):
    return [(w, scorer(w.summary)) for w in windows]


def choose_threshold(scored, target_far: float) -> float:
    """Smallest threshold whose FAR on these windows is <= target_far.

    A window is accepted as human when score > threshold.
    """
    bots = sorted(s for w, s in scored if s is not None and w.meta.label == "automated")
    if not bots:
        raise ValueError("calibration data has no scored automated windows")
    allowed = int(target_far * len(bots))  # bots we may let through
    return bots[len(bots) - 1 - allowed]


def metrics(scored, threshold: float) -> dict[str, object]:
    def rate(num: int, den: int) -> float | None:
        return round(num / den, 4) if den else None

    out: dict[str, object] = {"threshold": round(threshold, 6)}
    per_participant: dict[str, list[int]] = {}
    for label in ("human", "automated"):
        rows = [(w, s) for w, s in scored if w.meta.label == label]
        scored_rows = [(w, s) for w, s in rows if s is not None]
        accepted = sum(s > threshold for _, s in scored_rows)
        out[label] = {
            "windows": len(rows),
            "scored": len(scored_rows),
            "coverage": rate(len(scored_rows), len(rows)),
            "accepted": accepted,
        }
        if label == "human":
            for w, s in scored_rows:
                rej, n = per_participant.setdefault(w.meta.participant, [0, 0])
                per_participant[w.meta.participant] = [rej + (s <= threshold), n + 1]
    h, a = out["human"], out["automated"]
    out["far"] = rate(a["accepted"], a["scored"])
    out["frr"] = rate(h["scored"] - h["accepted"], h["scored"])
    frrs = {p: rate(r, n) for p, (r, n) in per_participant.items()}
    out["worst_participant_frr"] = max(frrs.values(), default=None)
    out["participant_frr"] = dict(sorted(frrs.items()))
    out["far_by_kind"] = {
        kind: rate(sum(s > threshold for w, s in rows), len(rows))
        for kind in sorted({w.meta.condition for w, _ in scored
                            if w.meta.label == "automated"})
        for rows in [[(w, s) for w, s in scored if w.meta.label == "automated"
                      and w.meta.condition == kind and s is not None]]
    }
    return out


def _require_both_labels(name: str, part: Sequence[Window]) -> None:
    if {w.meta.label for w in part} != {"human", "automated"}:
        raise ValueError(
            f"{name} split needs both human and automated data from "
            "different participants; record more participants or synth kinds")


def evaluate(windows: Sequence[Window],
             fit: Callable[[Sequence[Window]], Scorer],
             target_far: float = 0.01, salt: str = "pulse",
             trainable: bool = False) -> dict[str, object]:
    """Fit, set the threshold and test on disjoint participants.

    Test bots are whole synthetic kinds the scorer never saw. For trainable
    scorers the calibration side is split again: train on one part, pick the
    threshold on the other, so neither is tuned on its own training data.
    """
    calib, test = split_groups(windows, salt=salt)
    _require_both_labels("calibration", calib)
    _require_both_labels("test", test)
    if trainable:
        train_part, tune_part = split_groups(
            calib, salt=salt + ":inner", group_of=by_participant_or_bot_session)
        _require_both_labels("training", train_part)
        _require_both_labels("threshold-tuning", tune_part)
    else:
        train_part = tune_part = calib
    scorer = fit(train_part)
    threshold = choose_threshold(_scored(tune_part, scorer), target_far)
    return {
        "target_far": target_far,
        "trained_on_windows": len(train_part) if trainable else 0,
        "calibration_participants": sorted({w.meta.participant for w in calib}),
        "test_participants": sorted({w.meta.participant for w in test}),
        "calibration": metrics(_scored(tune_part, scorer), threshold),
        "test": metrics(_scored(test, scorer), threshold),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Evaluate Pulse scorers")
    p.add_argument("--root", default="data")
    p.add_argument("--scorer", choices=sorted(SCORERS), default="regularity")
    p.add_argument("--target-far", type=float, default=0.01)
    p.add_argument("--salt", default="pulse", help="changes the participant split")
    args = p.parse_args(argv)
    try:
        report = evaluate(load_dataset(args.root), SCORERS[args.scorer],
                          args.target_far, args.salt,
                          trainable=args.scorer in TRAINABLE)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
