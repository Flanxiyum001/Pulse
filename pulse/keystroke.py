"""Offline keystroke-timing feature baseline. Not a human detector.

Privacy: events carry no key identity. ``slot`` is an opaque, per-window
integer the collector uses only to pair a key-down with its key-up (for
example, a counter reassigned every window). Never pass key codes or text.
"""
from dataclasses import dataclass
from math import isfinite
from statistics import mean, pstdev
from typing import Iterable


@dataclass(frozen=True)
class KeyEvent:
    """A key transition; timestamp in milliseconds."""
    timestamp_ms: float
    slot: int
    down: bool


def _stats(values: list[float]) -> tuple[float | None, float | None]:
    return (mean(values), pstdev(values)) if values else (None, None)


def summarize_keystrokes(events: Iterable[KeyEvent]) -> dict[str, int | float | None]:
    """Summarize dwell (hold) and flight (last release -> next press) times.

    Presses made while another key is held count as rollover. Unpaired
    presses/releases (auto-repeat, dropped events) are counted, not timed.
    """
    samples = list(events)
    if any(not isfinite(e.timestamp_ms) for e in samples):
        raise ValueError("Timestamps must be finite")
    if any(b.timestamp_ms < a.timestamp_ms for a, b in zip(samples, samples[1:])):
        raise ValueError("Timestamps must be nondecreasing")

    held: dict[int, float] = {}
    dwells: list[float] = []
    flights: list[float] = []
    last_release: float | None = None
    rollover = unpaired = 0
    for e in samples:
        if e.down:
            if e.slot in held:
                unpaired += 1
                continue
            if held:
                rollover += 1
            elif last_release is not None:
                flights.append(e.timestamp_ms - last_release)
            held[e.slot] = e.timestamp_ms
            last_release = None
        else:
            start = held.pop(e.slot, None)
            if start is None:
                unpaired += 1
                continue
            dwells.append(e.timestamp_ms - start)
            if not held:
                last_release = e.timestamp_ms
    unpaired += len(held)

    dwell_mean, dwell_std = _stats(dwells)
    flight_mean, flight_std = _stats(flights)
    return {
        "keystroke_count": len(dwells),
        "dwell_mean_ms": dwell_mean,
        "dwell_std_ms": dwell_std,
        "flight_mean_ms": flight_mean,
        "flight_std_ms": flight_std,
        "rollover_count": rollover,
        "unpaired_count": unpaired,
    }
