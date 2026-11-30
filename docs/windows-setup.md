# Pulse v0.1 — Windows live diagnostics

Experimental local sensor research, not a human detector or anti-cheat.

## Setup

Install Python 3.10+ for Windows with Tcl/Tk enabled. From PowerShell in the repository:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-windows.txt
.\.venv\Scripts\python.exe -m pulse.desktop
```

Review the disclosure, check consent, and click **Start monitoring**. Move the mouse or press non-sensitive test keys. The window updates roughly every second; click **Stop monitoring** or close it to end collection. Restarting requires consent again. No administrator privileges, data export, network service, or auto-start are intended.

## Diagnostics and limitations

The Windows listener uses pynput OS input callbacks. The app keeps only the latest cursor position and event time within the current window, counters, and running moments. It ignores the keyboard callback's key payload; the library/OS necessarily handles input transiently. No key labels, text, raw event history or per-key dwell time are stored by Pulse. Key presses may include auto-repeat. Cursor deltas are screen pixels, not hardware raw counts, and games that lock or hide the cursor may not produce representative motion. Timing measures callback arrival, not hardware entropy. Empty windows are not evidence of automation. Synthetic or injected events can look like physical ones. No classification, signing, device integrity check, or anti-cheat compatibility is implemented.

Diagnostic summaries are displayed locally and replaced each window; stop clears them. The application does not intentionally write logs or transmit data. Do not run during sensitive activity or distribute to participants before independent privacy and Windows testing.

## Tests

From the repository root:

```powershell
py -m unittest discover -s tests -v
```

These unit tests require only Python and exercise synthetic inputs. Manual Windows acceptance checklist:

- Start without consent: no monitoring.
- Consent and start: active status; input counts change when moving/pressing keys.
- Idle: empty windows appear.
- Stop/close: display clears and counts cease; restart requires fresh consent.
- Test on multiple devices and games (with organizer permission), including cursor confinement.
- Inspect processes and network/file activity; verify no unexpected logging or transmission.
- Confirm listener failures stop collection and are visible.

Live Windows behavior is not validated by the synthetic tests.
