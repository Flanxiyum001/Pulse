"""Consent-based Windows input recorder (research prototype).

Captures mouse and keyboard *timing* through the Win32 Raw Input API and
writes only per-window feature summaries to a JSONL file. Raw events live in
memory for one window and are then discarded.

Never stored or written: key identities, typed text, cursor positions,
screenshots, audio. Key codes are mapped to opaque per-window slots inside
the aggregator and the mapping is cleared every window.

Usage (Windows, Python 3.10+, no dependencies):
    python -m pulse.recorder --out session.jsonl --minutes 10

Stop at any time with Ctrl+C. Nothing is sent over the network.
"""
import argparse
import json
import math
import sys
import threading
import time
from typing import Callable, TextIO

from pulse.baseline import regularity_flags
from pulse.features import Motion, summarize_motion, summarize_path
from pulse.keystroke import KeyEvent, summarize_keystrokes

DEFAULT_WINDOW_S = 5.0

CONSENT_TEXT = """\
Pulse recorder
--------------
While running, this program measures:
  - mouse movement timing and step size (relative movement only)
  - key press/release timing (NOT which keys; no text is recorded)
Every {window:g} s it writes a summary of those timings to:
  {out}
Raw events are discarded after each window. Nothing is sent over the network.
You can stop at any time with Ctrl+C, and delete the file whenever you like.
"""


class WindowAggregator:
    """Buffers raw events for one window, then reduces them to summaries.

    Thread-safe: ``on_*`` are called from the input thread, ``flush`` from
    another. ``clock`` returns milliseconds.
    """

    def __init__(self, clock: Callable[[], float]):
        self._clock = clock
        self._lock = threading.Lock()
        self._enabled = True
        self._origin = clock()
        self._reset(self._origin)

    def _reset(self, start_ms: float) -> None:
        self._start = start_ms
        self._motion: list[Motion] = []
        self._keys: list[KeyEvent] = []
        self._slots: dict[object, int] = {}
        self._injected = 0
        self._absolute = 0

    def set_enabled(self, enabled):
        """Atomically clear retained events and gate subsequent callbacks."""
        with self._lock:
            self._enabled = enabled
            self._reset(self._clock())

    def on_mouse(self, dx: int, dy: int, *, injected: bool = False,
                 absolute: bool = False) -> None:
        t = self._clock()
        with self._lock:
            if not self._enabled:
                return
            if injected:
                self._injected += 1
            elif absolute:  # tablets, remote desktop: not comparable
                self._absolute += 1
            elif dx or dy:
                self._motion.append(Motion(t, dx, dy))

    def on_key(self, key_id: object, down: bool, *, injected: bool = False) -> None:
        """``key_id`` is any hashable key identity; it never leaves this object."""
        t = self._clock()
        with self._lock:
            if not self._enabled:
                return
            if injected:
                self._injected += 1
                return
            slot = self._slots.setdefault(key_id, len(self._slots))
            self._keys.append(KeyEvent(t, slot, down))

    def flush(self) -> dict[str, object]:
        """Summarize and discard the current window, starting a new one."""
        now = self._clock()
        with self._lock:
            motion, keys = self._motion, self._keys
            injected, absolute, start = self._injected, self._absolute, self._start
            self._reset(now)
        m = summarize_motion(motion)
        k = summarize_keystrokes(keys)
        return {
            "window_start_s": round((start - self._origin) / 1000, 3),
            "window_s": round((now - start) / 1000, 3),
            "motion": m,
            "path": summarize_path(motion),
            "keys": k,
            "injected_count": injected,
            "absolute_mouse_count": absolute,
            "regularity": regularity_flags(motion=m, keys=k),
        }


def write_summary(out: TextIO, summary: dict[str, object]) -> None:
    out.write(json.dumps(summary, separators=(",", ":")) + "\n")
    out.flush()


# --------------------------------------------------------------------------
# Win32 Raw Input backend
# --------------------------------------------------------------------------

def run_raw_input(agg: WindowAggregator, ready: threading.Event,
                  hwnd_box: list) -> None:
    """Create a hidden message-only window and pump WM_INPUT into ``agg``.

    Blocks until the window receives WM_CLOSE. Must run on its own thread.
    """
    import ctypes
    from ctypes import wintypes as w

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

    WM_INPUT, WM_CLOSE, WM_DESTROY = 0x00FF, 0x0010, 0x0002
    RID_INPUT = 0x10000003
    RIM_TYPEMOUSE, RIM_TYPEKEYBOARD = 0, 1
    RIDEV_INPUTSINK = 0x00000100
    MOUSE_MOVE_ABSOLUTE = 0x01
    RI_KEY_BREAK, RI_KEY_E0, RI_KEY_E1 = 0x01, 0x02, 0x04
    HWND_MESSAGE = w.HWND(-3)

    class RAWINPUTHEADER(ctypes.Structure):
        _fields_ = [("dwType", w.DWORD), ("dwSize", w.DWORD),
                    ("hDevice", w.HANDLE), ("wParam", w.WPARAM)]

    class _Buttons(ctypes.Structure):
        _fields_ = [("usButtonFlags", w.USHORT), ("usButtonData", w.USHORT)]

    class _ButtonsUnion(ctypes.Union):
        _fields_ = [("ulButtons", w.ULONG), ("s", _Buttons)]

    class RAWMOUSE(ctypes.Structure):
        _fields_ = [("usFlags", w.USHORT), ("u", _ButtonsUnion),
                    ("ulRawButtons", w.ULONG), ("lLastX", w.LONG),
                    ("lLastY", w.LONG), ("ulExtraInformation", w.ULONG)]

    class RAWKEYBOARD(ctypes.Structure):
        _fields_ = [("MakeCode", w.USHORT), ("Flags", w.USHORT),
                    ("Reserved", w.USHORT), ("VKey", w.USHORT),
                    ("Message", w.UINT), ("ExtraInformation", w.ULONG)]

    class _Data(ctypes.Union):
        _fields_ = [("mouse", RAWMOUSE), ("keyboard", RAWKEYBOARD)]

    class RAWINPUT(ctypes.Structure):
        _fields_ = [("header", RAWINPUTHEADER), ("data", _Data)]

    class RAWINPUTDEVICE(ctypes.Structure):
        _fields_ = [("usUsagePage", w.USHORT), ("usUsage", w.USHORT),
                    ("dwFlags", w.DWORD), ("hwndTarget", w.HWND)]

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [("style", w.UINT), ("lpfnWndProc", WNDPROC),
                    ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                    ("hInstance", w.HINSTANCE), ("hIcon", w.HICON),
                    ("hCursor", w.HANDLE), ("hbrBackground", w.HBRUSH),
                    ("lpszMenuName", w.LPCWSTR), ("lpszClassName", w.LPCWSTR)]

    user32.DefWindowProcW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.GetRawInputData.argtypes = [w.HANDLE, w.UINT, ctypes.c_void_p,
                                       ctypes.POINTER(w.UINT), w.UINT]
    user32.GetRawInputData.restype = w.UINT
    user32.CreateWindowExW.argtypes = [w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                       ctypes.c_int, w.HWND, w.HMENU,
                                       w.HINSTANCE, w.LPVOID]
    user32.CreateWindowExW.restype = w.HWND
    user32.RegisterRawInputDevices.argtypes = [ctypes.POINTER(RAWINPUTDEVICE),
                                               w.UINT, w.UINT]
    user32.GetMessageW.argtypes = [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(w.MSG)]
    user32.DispatchMessageW.restype = LRESULT
    kernel32.GetModuleHandleW.restype = w.HMODULE

    buf = RAWINPUT()
    header_size = ctypes.sizeof(RAWINPUTHEADER)

    def handle_input(lparam: int) -> None:
        size = w.UINT(ctypes.sizeof(buf))
        got = user32.GetRawInputData(w.HANDLE(lparam), RID_INPUT,
                                     ctypes.byref(buf), ctypes.byref(size),
                                     header_size)
        if got in (0, 0xFFFFFFFF):
            return
        # Input synthesized with SendInput arrives with no source device.
        injected = not buf.header.hDevice
        if buf.header.dwType == RIM_TYPEMOUSE:
            m = buf.data.mouse
            agg.on_mouse(m.lLastX, m.lLastY, injected=injected,
                         absolute=bool(m.usFlags & MOUSE_MOVE_ABSOLUTE))
        elif buf.header.dwType == RIM_TYPEKEYBOARD:
            k = buf.data.keyboard
            if k.MakeCode == 0xFF or k.VKey == 0xFF:  # fake/overrun keys
                return
            key_id = (k.MakeCode, bool(k.Flags & (RI_KEY_E0 | RI_KEY_E1)))
            agg.on_key(key_id, not (k.Flags & RI_KEY_BREAK), injected=injected)

    @WNDPROC
    def wndproc(hwnd, msg, wparam, lparam):
        if msg == WM_INPUT:
            try:
                handle_input(lparam)
            except Exception as exc:  # never let errors escape into Win32
                print(f"input error: {exc}", file=sys.stderr)
        elif msg == WM_CLOSE:
            user32.DestroyWindow(hwnd)
            return 0
        elif msg == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    hinst = kernel32.GetModuleHandleW(None)
    wc = WNDCLASSW(lpfnWndProc=wndproc, hInstance=hinst,
                   lpszClassName="PulseRecorderSink")
    if not user32.RegisterClassW(ctypes.byref(wc)):
        raise ctypes.WinError(ctypes.get_last_error())
    hwnd = user32.CreateWindowExW(0, wc.lpszClassName, "Pulse", 0, 0, 0, 0, 0,
                                  HWND_MESSAGE, None, hinst, None)
    if not hwnd:
        raise ctypes.WinError(ctypes.get_last_error())

    devices = (RAWINPUTDEVICE * 2)(
        RAWINPUTDEVICE(0x01, 0x02, RIDEV_INPUTSINK, hwnd),  # mouse
        RAWINPUTDEVICE(0x01, 0x06, RIDEV_INPUTSINK, hwnd),  # keyboard
    )
    if not user32.RegisterRawInputDevices(devices, 2, ctypes.sizeof(RAWINPUTDEVICE)):
        raise ctypes.WinError(ctypes.get_last_error())

    hwnd_box.append(hwnd)
    ready.set()
    msg = w.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))
    user32.UnregisterClassW(wc.lpszClassName, hinst)


class RawInputSession:
    """Start/stop wrapper around ``run_raw_input`` on a background thread.

    ``backend`` is injectable for tests; it receives (aggregator, ready,
    handle_box) and must block until asked to stop.
    """

    def __init__(self, agg: WindowAggregator, backend=None):
        self.agg = agg
        self._backend = backend or run_raw_input
        self._thread: threading.Thread | None = None
        self._handle: list = []
        self.agg.set_enabled(False)

    def start(self) -> None:
        if self.alive:
            raise RuntimeError("capture already running")
        ready, errors = threading.Event(), []
        self._handle = []
        self.agg.set_enabled(True)

        def pump() -> None:
            try:
                self._backend(self.agg, ready, self._handle)
            except Exception as exc:
                errors.append(exc)
                ready.set()

        self._thread = threading.Thread(target=pump, name="pulse-raw-input",
                                        daemon=True)
        self._thread.start()
        ready.wait(timeout=5)
        if errors or not self._handle or not self.alive:
            self.stop()
            raise RuntimeError(f"could not start input capture: "
                               f"{errors[0] if errors else 'timed out'}")
        self.agg.flush()  # discard anything captured during start-up

    @property
    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        self.agg.set_enabled(False)
        if self._handle and sys.platform == "win32":
            import ctypes
            from ctypes import wintypes as w
            post = ctypes.windll.user32.PostMessageW
            post.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
            post.restype = w.BOOL
            post(self._handle[0], 0x0010, 0, 0)  # WM_CLOSE
        if self._thread is not None:
            self._thread.join(timeout=2)
        if self.alive:
            print("Capture thread did not exit; input buffering disabled. Close the application.", file=sys.stderr)
            return
        self._thread = None
        self._handle = []


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", required=True, help="JSONL file to append summaries to")
    p.add_argument("--minutes", type=float, default=None,
                   help="stop automatically after this many minutes")
    p.add_argument("--window", type=float, default=DEFAULT_WINDOW_S,
                   help="seconds per summary window (default 5)")
    p.add_argument("--yes", action="store_true",
                   help="skip the interactive consent prompt")
    args = p.parse_args(argv)

    if sys.platform != "win32":
        print("The recorder currently supports Windows only.", file=sys.stderr)
        return 2
    if not math.isfinite(args.window) or args.window <= 0:
        p.error("--window must be finite and positive")
    if args.minutes is not None and (not math.isfinite(args.minutes) or args.minutes <= 0):
        p.error("--minutes must be finite and positive")

    print(CONSENT_TEXT.format(window=args.window, out=args.out))
    if not args.yes and input('Type "yes" to start: ').strip().lower() != "yes":
        print("Not started.")
        return 1

    agg = WindowAggregator(clock=lambda: time.perf_counter_ns() / 1e6)
    capture = RawInputSession(agg)
    try:
        capture.start()
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1

    deadline = None if args.minutes is None else time.monotonic() + args.minutes * 60
    windows = 0
    print("Recording. Press Ctrl+C to stop.")
    failed = False
    try:
        with open(args.out, "a", encoding="utf-8") as out:
            while deadline is None or time.monotonic() < deadline:
                time.sleep(args.window)
                if not capture.alive:
                    print("Input capture stopped unexpectedly.", file=sys.stderr)
                    failed = True
                    break
                s = agg.flush()
                write_summary(out, s)
                windows += 1
                print(f"\rwindows={windows} moves={s['motion']['event_count']} "
                      f"keys={s['keys']['keystroke_count']} "
                      f"injected={s['injected_count']} "
                      f"flags={','.join(s['regularity']['reasons']) or '-'}   ",
                      end="", flush=True)
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, RuntimeError):
        print("Recording failed; partial output must not be used for training.", file=sys.stderr)
        failed = True
    finally:
        capture.stop()
    print(f"\nStopped. Wrote {windows} window summaries to {args.out}.")
    return 1 if failed or windows == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
