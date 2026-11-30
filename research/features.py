"""Offline, privacy-minimizing feature baseline. Not a human detector."""
from dataclasses import dataclass
from math import hypot, isfinite
from statistics import mean, pstdev
from typing import Iterable


@dataclass(frozen=True)
class Motion:
    """Relative motion in device units; timestamp in milliseconds."""
    timestamp_ms: float
    dx: float
    dy: float


def _stats(values: list[float]) -> tuple[float | None, float | None]:
    return (mean(values), pstdev(values)) if values else (None, None)


def summarize_motion(events: Iterable[Motion]) -> dict[str, int | float | None]:
    """Summarize one window without retaining coordinates or timestamps."""
    samples = list(events)
    if any(not all(isfinite(v) for v in (e.timestamp_ms, e.dx, e.dy))
           for e in samples):
        raise ValueError("Motion values must be finite")
    intervals = [b.timestamp_ms - a.timestamp_ms
                 for a, b in zip(samples, samples[1:])]
    if any(dt < 0 for dt in intervals):
        raise ValueError("Timestamps must be nondecreasing")
    distances = [hypot(e.dx, e.dy) for e in samples]
    interval_mean, interval_std = _stats(intervals)
    motion_mean, motion_std = _stats(distances)
    return {
        "event_count": len(samples),
        "duration_ms": sum(intervals),
        "interval_mean_ms": interval_mean,
        "interval_std_ms": interval_std,
        "motion_mean": motion_mean,
        "motion_std": motion_std,
        "zero_interval_count": sum(dt == 0 for dt in intervals),
    }


if __name__ == "__main__":
    import json
    # Synthetic example only; no system input capture.
    demo = [Motion(0, 1, 2), Motion(8, 2, 1), Motion(19, 3, -1)]
    print(json.dumps(summarize_motion(demo), indent=2))
