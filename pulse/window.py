"""Thread-safe, constant-space aggregation of consented input events."""
from math import hypot, sqrt
from threading import Lock
from time import monotonic


class Moments:
    def __init__(self):
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0

    def add(self, value):
        self.n += 1
        delta = value - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (value - self.mean)

    def summary(self):
        return {
            "count": self.n,
            "mean": self.mean if self.n else None,
            "std": sqrt(max(0, self.m2 / self.n)) if self.n else None,
        }


class Window:
    """No identities, raw histories, or cross-window timing intervals."""

    def __init__(self, clock=monotonic):
        self._clock = clock
        self._lock = Lock()
        self._active = False
        self._reset(clock())

    def _reset(self, now):
        self._start = now
        self._mouse_count = self._key_count = 0
        self._last_mouse = self._last_key = self._position = None
        self._mouse_gap = Moments()
        self._key_gap = Moments()
        self._distance = Moments()

    def start(self, *, consent=False):
        with self._lock:
            if not consent or self._active:
                raise ValueError("Explicit consent and an inactive session are required")
            self._reset(self._clock())
            self._active = True

    def stop(self):
        with self._lock:
            self._active = False
            self._reset(self._clock())

    def mouse_move(self, x, y):
        with self._lock:
            if not self._active:
                return
            now = self._clock()
            self._mouse_count += 1
            if self._position is not None:
                px, py = self._position
                self._distance.add(hypot(x - px, y - py))
                self._mouse_gap.add((now - self._last_mouse) * 1000)
            self._position = (x, y)
            self._last_mouse = now

    def key_press(self):
        with self._lock:
            if not self._active:
                return
            now = self._clock()
            self._key_count += 1
            if self._last_key is not None:
                self._key_gap.add((now - self._last_key) * 1000)
            self._last_key = now

    def snapshot(self):
        with self._lock:
            if not self._active:
                return None
            now = self._clock()
            result = {
                "window_ms": round((now - self._start) * 1000, 2),
                "mouse_events": self._mouse_count,
                "key_press_events": self._key_count,
                "mouse_interval_ms": self._mouse_gap.summary(),
                "key_press_interval_ms": self._key_gap.summary(),
                "cursor_step_px": self._distance.summary(),
            }
            self._reset(now)
            return result
