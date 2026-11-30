"""Visible opt-in Windows diagnostics; no persistence or network."""
import argparse
import json
import sys
from pulse.window import Window


def main():
    if sys.platform != "win32":
        raise SystemExit("Live collection is supported on Windows only.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", help="Optional local experimental JSON model")
    args = parser.parse_args()
    from pulse.behavior_cli import load_model
    model = load_model(args.model) if args.model else None
    import tkinter as tk
    from tkinter import messagebox
    from pynput import mouse, keyboard

    root = tk.Tk()
    root.title("Pulse — local input diagnostics")
    root.geometry("640x570")
    consent = tk.BooleanVar(value=False)
    status = tk.StringVar(value="STOPPED — no monitoring")
    active = None
    listeners = []
    timer = None

    tk.Label(root, textvariable=status, font=("Segoe UI", 14, "bold")).pack(pady=10)
    tk.Label(root, text="While active, Pulse observes mouse movement and key press timing "
             "across your desktop. It discards key identities, shows only local aggregate "
             "diagnostics, and sends nothing over the network. Stop before sensitive activity.",
             wraplength=590, justify="left").pack(padx=12, pady=8)
    checkbox = tk.Checkbutton(root, text="I consent to this session", variable=consent)
    checkbox.pack(pady=8)
    output = tk.Text(root, height=22, width=70, state="disabled")
    output.pack(side="bottom", padx=12, pady=12, fill="both", expand=True)

    def show(data=""):
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert("1.0", data)
        output.configure(state="disabled")

    def stop():
        nonlocal active, listeners, timer
        if timer is not None:
            root.after_cancel(timer)
            timer = None
        if active is not None:
            active.stop()
            active = None
        for listener in listeners:
            try:
                listener.stop()
            except Exception:
                pass
        for listener in listeners:
            try:
                if listener.ident is not None:
                    listener.join(timeout=0.5)
            except Exception:
                pass
        listeners = [listener for listener in listeners if listener.is_alive()]
        consent.set(False)
        checkbox.configure(state="normal")
        start_button.configure(state="disabled" if listeners else "normal")
        status.set("STOPPED — restart app to clear listener" if listeners
                   else "STOPPED — no monitoring")
        show()

    def tick():
        nonlocal timer
        timer = None
        if active is None:
            return
        if not all(listener.is_alive() for listener in listeners):
            stop()
            messagebox.showerror("Pulse", "Input listener stopped unexpectedly.")
            return
        data = active.snapshot()
        if model is not None:
            try:
                data = {"window": data, "experimental_prediction": model.predict(data)}
            except (ValueError, KeyError, TypeError, OverflowError):
                data = {"window": data, "experimental_prediction": {"label": "uncertain", "reason": "invalid_aggregate"}}
        show(json.dumps(data, indent=2))
        timer = root.after(1000, tick)

    def start():
        nonlocal active, listeners, timer
        if active is not None or listeners:
            return
        if not consent.get():
            messagebox.showinfo("Pulse", "Please consent before starting.")
            return
        session = Window()
        session.start(consent=True)
        active = session
        try:
            listeners.append(mouse.Listener(on_move=lambda x, y, *unused: session.mouse_move(x, y)))
            listeners.append(keyboard.Listener(on_press=lambda *unused: session.key_press()))
            for listener in listeners:
                listener.start()
        except Exception:
            stop()
            messagebox.showerror("Pulse", "Could not start input listeners.")
            return
        status.set("ACTIVE — local input timing monitoring")
        checkbox.configure(state="disabled")
        start_button.configure(state="disabled")
        timer = root.after(1000, tick)

    def close():
        stop()
        root.destroy()

    start_button = tk.Button(root, text="Start monitoring", command=start)
    start_button.pack(side="left", padx=20)
    tk.Button(root, text="Stop monitoring", command=stop).pack(side="left")
    root.protocol("WM_DELETE_WINDOW", close)
    try:
        root.mainloop()
    finally:
        if active is not None:
            active.stop()
        for listener in listeners:
            try:
                listener.stop()
            except Exception:
                pass


if __name__ == "__main__":
    main()
