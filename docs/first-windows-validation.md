# First physical Windows validation — researcher-only dry run

Status: not executed on physical hardware. The following steps are for the owner or a consenting adult tester on their own PC, not a recruited beta cohort. No classification or launch decision may be based on this test.

## Setup

Use a normal Windows account, Python 3.10+ with Tcl/Tk, Git and PowerShell. From a fresh checkout of the reviewed candidate:

```powershell
git clone https://github.com/Flanxiyum001/Pulse.git Pulse-validation
cd Pulse-validation
# Replace REVIEWED_COMMIT with the exact commit approved for the study.
git checkout --detach REVIEWED_COMMIT
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[attestation]"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m pulse.desktop
```

Do not run any capture in the background, while entering credentials, or without consent. First test with no model and no network API. The desktop app displays summaries without intentionally writing data.

## Acceptance sequence

1. Click Start without consent: it must refuse and remain stopped.
2. Consent and start. Move the mouse continuously for 15 seconds: mouse moves should be nonzero in active windows.
3. Type harmless practice text for 15 seconds: keystroke counts should be nonzero, and no typed text or key identities should appear.
4. Leave the computer idle for 15 seconds: after a complete idle window, counts should be zero unless physical input is occurring.
5. Click Stop. Check that the display clears, status is stopped, and restarting requires fresh consent.
6. Repeat start/stop three times, then close while active. Confirm the process exits in Task Manager. If capture does not stop, terminate the app and do not continue testing.
7. Optionally test a permitted offline cursor-lock game for a minute. Never run automation against a game or a third-party service.
8. Observe CPU and working set at idle and during active capture. Record the sampling method, median/peak and approximate duration using the blank hardware template. Verify no unexpected network or file activity.

Record pass/fail/not tested for every step. Do not assume all devices produce comparable data. Some software-injected inputs may not be detected.

## Optional local feasibility recording

Only after passing the basic checks, choose a private location on encrypted storage and consent to a short recording. Keep these exploratory sessions separate from any future preregistered holdout.

```powershell
.\.venv\Scripts\python.exe -m pulse.dataset record --root private\feasibility --participant P01 --device D01 --condition mouse --minutes 2
.\.venv\Scripts\python.exe -m pulse.dataset record --root private\feasibility --participant P01 --device D01 --condition typing --minutes 2
.\.venv\Scripts\python.exe -m pulse.dataset record --root private\feasibility --participant P01 --device D01 --condition idle --minutes 2
.\.venv\Scripts\python.exe -m pulse.dataset list --root private\feasibility
```

Each session prompts for consent. Stop with Ctrl+C. The recorder now returns failure for interrupted capture with zero windows, unexpected capture loss, and output failures; the dataset wrapper removes the failed session's partial data. Manually inspect any interrupted or abnormal sessions before use. All three sessions are from the same participant/device and must never be separated across training/calibration/test splits. These sessions are feasibility checks, not evidence of detector accuracy.

Report only pass/fail/not tested, aggregate window counts and resource metrics. Never post the private JSONL files or metadata, keys, credentials, identifying screenshots or consent records publicly. Repeat on three distinct PCs before expanding; follow the independent beta protocol for later cohorts. No real-world accuracy can be claimed until a held-out evaluation has been completed.
