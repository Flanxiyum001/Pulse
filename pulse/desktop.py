"""Visible opt-in Windows diagnostics; no persistence or network.

    python -m pulse.desktop [--model model.json] [--threshold 0.5]

Shows live per-window input summaries (and, optionally, an experimental
model score) while the user has consented and monitoring is ACTIVE. Nothing
is written to disk; use ``python -m pulse.dataset record`` to record.
"""
import argparse
import sys
import time
from typing import Callable, Mapping

from pulse.recorder import RawInputSession, WindowAggregator

DISCLOSURE = (
    "While active, Pulse observes mouse movement and key press/release timing "
    "across your desktop through Windows Raw Input. It never records which keys "
    "you press, any text or cursor positions; it shows only local per-window "
    "summaries and sends nothing over the network. Stop before sensitive activity.")


def _fmt(value, digits=2) -> str:
    return "-" if value is None else f"{value:.{digits}f}"


def describe(summary: Mapping, scorer: Callable | None = None,
             threshold: float = 0.5) -> str:
    """Human-readable text for one window summary (pure; unit-tested)."""
    m, k = summary.get("motion") or {}, summary.get("keys") or {}
    path = summary.get("path") or {}
    reg = summary.get("regularity") or {}
    lines = [
        f"Window: {summary.get('window_s', 0):.1f} s",
        "",
        f"Mouse moves:        {m.get('event_count', 0)}",
        f"  interval mean/sd: {_fmt(m.get('interval_mean_ms'))} / "
        f"{_fmt(m.get('interval_std_ms'))} ms",
        f"  smoothness:       {_fmt(path.get('velocity_autocorr'))}",
        f"  mean turn (rad):  {_fmt(path.get('turn_angle_mean'))}",
        f"  strokes:          {path.get('stroke_count', 0)}",
        f"Keystrokes:         {k.get('keystroke_count', 0)}",
        f"  hold mean/sd:     {_fmt(k.get('dwell_mean_ms'))} / "
        f"{_fmt(k.get('dwell_std_ms'))} ms",
        f"  gap mean/sd:      {_fmt(k.get('flight_mean_ms'))} / "
        f"{_fmt(k.get('flight_std_ms'))} ms",
        f"Software-injected:  {summary.get('injected_count', 0)}",
        f"Regularity flags:   {', '.join(reg.get('reasons') or []) or 'none'}",
    ]
    if scorer is not None:
        try:
            score = scorer(summary)
        except (ValueError, KeyError, TypeError, OverflowError):
            score, verdict = None, "invalid window"
        else:
            verdict = ("not enough input" if score is None
                       else "consistent with live input" if score > threshold
                       else "needs review")
        lines += ["", "Experimental model (evidence, not a verdict):",
                  f"  score:   {_fmt(score, 3)}  (threshold {threshold:g})",
                  f"  result:  {verdict}"]
        model = getattr(scorer, "model", None)
        if score is not None and model is not None:
            lines.append("  largest contributions: " + ", ".join(
                f"{n} {v:+.2f}" for n, v in model.explain(summary, top=3)))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", help="optional local model.json from pulse.model")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--window", type=float, default=5.0,
                        help="seconds per window (the model expects 5)")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        print("Live collection is supported on Windows only.", file=sys.stderr)
        return 2
    scorer = None
    if args.model:
        from pulse.model import HybridScorer, load
        scorer = HybridScorer(load(args.model))

    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.title("Pulse — local input diagnostics")
    root.geometry("640x600")
    consent = tk.BooleanVar(value=False)
    status = tk.StringVar(value="STOPPED — no monitoring")
    capture: RawInputSession | None = None
    timer = None

    tk.Label(root, textvariable=status, font=("Segoe UI", 14, "bold")).pack(pady=10)
    tk.Label(root, text=DISCLOSURE, wraplength=590, justify="left").pack(padx=12, pady=8)
    checkbox = tk.Checkbutton(root, text="I consent to this session", variable=consent)
    checkbox.pack(pady=8)
    output = tk.Text(root, height=24, width=72, state="disabled",
                     font=("Consolas", 10))
    output.pack(side="bottom", padx=12, pady=12, fill="both", expand=True)

    def show(text: str = "") -> None:
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert("1.0", text)
        output.configure(state="disabled")

    def stop() -> None:
        nonlocal capture, timer
        if timer is not None:
            root.after_cancel(timer)
            timer = None
        if capture is not None:
            capture.stop()
            capture.agg.flush()  # drop anything buffered
            capture = None
        consent.set(False)
        checkbox.configure(state="normal")
        start_button.configure(state="normal")
        status.set("STOPPED — no monitoring")
        show()

    def tick() -> None:
        nonlocal timer
        timer = None
        if capture is None:
            return
        if not capture.alive:
            stop()
            messagebox.showerror("Pulse", "Input capture stopped unexpectedly.")
            return
        show(describe(capture.agg.flush(), scorer, args.threshold))
        timer = root.after(int(args.window * 1000), tick)

    def start() -> None:
        nonlocal capture, timer
        if capture is not None:
            return
        if not consent.get():
            messagebox.showinfo("Pulse", "Please consent before starting.")
            return
        session = RawInputSession(
            WindowAggregator(clock=lambda: time.perf_counter_ns() / 1e6))
        try:
            session.start()
        except RuntimeError as exc:
            messagebox.showerror("Pulse", str(exc))
            stop()
            return
        capture = session
        status.set("ACTIVE — local input timing monitoring")
        checkbox.configure(state="disabled")
        start_button.configure(state="disabled")
        show(f"Collecting the first {args.window:g}-second window…")
        timer = root.after(int(args.window * 1000), tick)

    def close() -> None:
        stop()
        root.destroy()

    start_button = tk.Button(root, text="Start monitoring", command=start)
    start_button.pack(side="left", padx=20)
    tk.Button(root, text="Stop monitoring", command=stop).pack(side="left")
    root.protocol("WM_DELETE_WINDOW", close)
    try:
        root.mainloop()
    finally:
        if capture is not None:
            capture.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
