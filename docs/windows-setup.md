# Pulse — Windows setup and manual verification

Experimental local sensor research, not a human detector or anti-cheat.

## Setup

Install Python 3.10+ for Windows with Tcl/Tk enabled (the default python.org installer includes it). There is nothing else to install. From PowerShell in the repository:

```powershell
py -m pulse.desktop
```

Review the disclosure, tick the consent box and click **Start monitoring**. Every 5 seconds the window shows a summary of your mouse and keyboard timing. Click **Stop monitoring** or close the window to end collection. Restarting requires consent again. No administrator rights, network service or auto-start are used, and the desktop app writes nothing to disk.

To see an experimental model score as well, pass a trained model (see [the model guide](behavioral-intelligence.md)):

```powershell
py -m pulse.desktop --model private\model.json --threshold 0.5
```

To record labeled sessions for a dataset, use the recorder instead. It asks for consent in the console and writes only per-window summaries:

```powershell
py -m pulse.dataset record --root private\data --participant P01 --device desk-pc --condition ranked --minutes 10
```

## How capture works

Pulse uses the Windows Raw Input API through a hidden message-only window. Because it reads the relative mouse movement that games use, it is designed to keep working when a game locks or hides the cursor; this still requires hardware/game testing. It does not install a system-wide hook.

- **Kept for one window, then discarded:** relative mouse steps with timestamps, and key down/up times. Each key is mapped to an anonymous number that is reset every window.
- **Never stored or shown:** which keys were pressed, text, cursor positions, screenshots or audio.
- **Input marked as injected by the capture path** is counted separately and excluded from the features. Raw Input does not guarantee that software-generated input is identified; hardware emulation and other input paths may not be detected.
- **Absolute mouse input** (drawing tablets, Remote Desktop) is counted separately and excluded.

Timing is measured when Windows delivers each event to Pulse, not at the hardware. Jitter and resource overhead have not yet been measured. An empty window is not evidence of automation.

## Manual acceptance checklist

- Start without consent: nothing is monitored.
- Consent and start: status shows ACTIVE, and the mouse and keystroke counts change as you use them.
- Idle: windows show zero input, and the model (if loaded) reports "not enough input".
- In a game that locks the cursor (with organizer permission): mouse moves are still counted.
- If separately authorized, test input injection in an isolated offline harness; record whether the counter changes rather than assuming detection. Do not automate third-party games.
- Stop or close: the display clears and counts stop. Restarting requires fresh consent.
- Check Task Manager and the network/file activity: no unexpected logging or transmission.
- If capture fails, the app shows an error and stops instead of silently continuing.

The automated tests (`py -m unittest discover -s tests -v`) use simulated input only. They don't validate live Windows behavior.
