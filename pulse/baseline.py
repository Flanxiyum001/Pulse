"""Naive scripted-input baseline.

This is a *comparison floor* for Phase 2 evaluation, not a detector. It only
flags input that is suspiciously regular (e.g. a macro with fixed delays).
Any competent bot adds jitter and will pass. Report results from real models
against this baseline; never use it to penalize players.
"""
from typing import Mapping

Summary = Mapping[str, int | float | None]


def _cv(mean: float | None, std: float | None) -> float | None:
    """Coefficient of variation; None if undefined."""
    if mean is None or std is None or mean <= 0:
        return None
    return std / mean


def regularity_flags(motion: Summary | None = None,
                     keys: Summary | None = None,
                     min_events: int = 20,
                     cv_threshold: float = 0.05) -> dict[str, object]:
    """Return reasons a window looks machine-regular, plus coverage info.

    ``status`` is ``"insufficient_data"``, ``"regular"`` or ``"no_flags"``.
    """
    reasons: list[str] = []
    checked = 0

    if motion and (motion.get("event_count") or 0) >= min_events:
        checked += 1
        cv = _cv(motion.get("interval_mean_ms"), motion.get("interval_std_ms"))
        if cv is not None and cv < cv_threshold:
            reasons.append("motion_intervals_near_constant")
        cv = _cv(motion.get("motion_mean"), motion.get("motion_std"))
        if cv is not None and cv < cv_threshold:
            reasons.append("motion_step_near_constant")

    if keys and (keys.get("keystroke_count") or 0) >= min_events:
        checked += 1
        cv = _cv(keys.get("dwell_mean_ms"), keys.get("dwell_std_ms"))
        if cv is not None and cv < cv_threshold:
            reasons.append("dwell_near_constant")
        cv = _cv(keys.get("flight_mean_ms"), keys.get("flight_std_ms"))
        if cv is not None and cv < cv_threshold:
            reasons.append("flight_near_constant")

    status = ("insufficient_data" if not checked
              else "regular" if reasons else "no_flags")
    return {"status": status, "reasons": reasons, "signals_checked": checked}
