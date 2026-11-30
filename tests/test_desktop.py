import threading
import unittest

from pulse.desktop import describe
from pulse.recorder import RawInputSession, WindowAggregator


class FakeClock:
    t = 0.0

    def __call__(self):
        return self.t


def summary_with_input():
    clock = FakeClock()
    agg = WindowAggregator(clock)
    for i in range(30):
        clock.t = i * 9.0 + (i % 3)
        agg.on_mouse(3 + i % 4, 1)
    clock.t = 400
    agg.on_key("x", True)
    clock.t = 480
    agg.on_key("x", False)
    clock.t = 5000
    return agg.flush()


class DescribeTest(unittest.TestCase):
    def test_without_model(self):
        text = describe(summary_with_input())
        self.assertIn("Mouse moves:        30", text)
        self.assertIn("Keystrokes:         1", text)
        self.assertNotIn("Experimental model", text)

    def test_with_model_verdicts(self):
        s = summary_with_input()
        self.assertIn("consistent with live input", describe(s, lambda _: 0.9))
        self.assertIn("needs review", describe(s, lambda _: 0.1))
        self.assertIn("not enough input", describe(s, lambda _: None))

    def test_scorer_error_is_shown_not_raised(self):
        def broken(_):
            raise ValueError("bad")
        self.assertIn("invalid window", describe(summary_with_input(), broken))


class RawInputSessionTest(unittest.TestCase):
    def test_start_stop_with_fake_backend(self):
        stop = threading.Event()

        def backend(agg, ready, handle):
            handle.append(1)
            ready.set()
            stop.wait(2)

        session = RawInputSession(WindowAggregator(FakeClock()), backend)
        session.start()
        self.assertTrue(session.alive)
        stop.set()
        session.stop()
        self.assertFalse(session.alive)

    def test_backend_failure_raises(self):
        def backend(agg, ready, handle):
            raise OSError("no raw input")

        with self.assertRaises(RuntimeError):
            RawInputSession(WindowAggregator(FakeClock()), backend).start()


if __name__ == "__main__":
    unittest.main()
