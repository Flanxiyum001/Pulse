"""Offline, privacy-minimizing feature baseline. Not a human detector."""
from dataclasses import dataclass
from math import atan2, hypot, isfinite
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


STROKE_GAP_MS = 60.0


def _autocorr(xs: list[float]) -> float | None:
    """Lag-1 autocorrelation; None if undefined."""
    if len(xs) < 3:
        return None
    m = mean(xs)
    den = sum((x - m) ** 2 for x in xs)
    if den == 0:
        return None
    return sum((a - m) * (b - m) for a, b in zip(xs, xs[1:])) / den


def summarize_path(events: Iterable[Motion]) -> dict[str, int | float | None]:
    """Shape-of-movement features for one window (no positions retained).

    Human pointing tends to be smooth step to step (high velocity
    autocorrelation), mostly straight within a stroke (small turn angles),
    bell-shaped in speed (peak then a slow-down into the target) and to
    contain small corrective sub-movements. Independent random jitter has
    near-zero autocorrelation and ~90 degree average turns.
    """
    samples = [e for e in events if e.dx or e.dy]
    dxs = [e.dx for e in samples]
    dys = [e.dy for e in samples]
    ac = [a for a in (_autocorr(dxs), _autocorr(dys)) if a is not None]

    turns: list[float] = []
    for a, b in zip(samples, samples[1:]):
        if b.timestamp_ms - a.timestamp_ms > STROKE_GAP_MS:
            continue
        ang = abs(atan2(a.dx * b.dy - a.dy * b.dx, a.dx * b.dx + a.dy * b.dy))
        turns.append(ang)

    strokes: list[list[float]] = []
    prev_t: float | None = None
    for e in samples:
        dt = 1.0 if prev_t is None else e.timestamp_ms - prev_t
        if prev_t is None or dt > STROKE_GAP_MS:
            strokes.append([])
            dt = 1.0
        strokes[-1].append(hypot(e.dx, e.dy) / max(dt, 1.0))
        prev_t = e.timestamp_ms

    peak_pos: list[float] = []
    end_ratio: list[float] = []
    submoves: list[int] = []
    long_strokes = [st for st in strokes if len(st) >= 6]
    for st in long_strokes:
        peak = max(range(len(st)), key=st.__getitem__)
        peak_pos.append(peak / (len(st) - 1))
        tail = st[-max(1, len(st) // 5):]
        end_ratio.append(mean(tail) / st[peak] if st[peak] else 1.0)
        submoves.append(sum(1 for a, b, c in zip(st, st[1:], st[2:])
                            if b < a and b < c and b < 0.8 * max(a, c)))
    return {
        "stroke_count": len(long_strokes),
        "velocity_autocorr": mean(ac) if ac else None,
        "turn_angle_mean": mean(turns) if turns else None,
        "peak_position_mean": mean(peak_pos) if peak_pos else None,
        "end_speed_ratio": mean(end_ratio) if end_ratio else None,
        "submovements_per_stroke": mean(submoves) if submoves else None,
    }


if __name__ == "__main__":
    import json
    # Synthetic example only; no system input capture.
    demo = [Motion(0, 1, 2), Motion(8, 2, 1), Motion(19, 3, -1)]
    print(json.dumps(summarize_motion(demo), indent=2))
