# Pulse — model, dataset and evaluation

An experimental, dependency-free pipeline. It is not proof of humanity or identity, and it must not be used to ban players or gate accounts. Low scores are a reason for a person to review a session.

## 1. Record a consented dataset

Each session produces two files under the dataset folder: `<session>.jsonl` (one summary per 5-second window) and `<session>.meta.json` (label, participant code, device, condition and consent).

```powershell
py -m pulse.dataset record --root private\data --participant P01 --device desk-pc --condition ranked --minutes 10
py -m pulse.dataset synth  --root private\data --sessions 3 --minutes 5
py -m pulse.dataset list   --root private\data
```

- **Participant codes** must look like `P01`. Names, Discord tags and emails are rejected. Keep the code-to-person mapping offline.
- **Consent** is required. Before recording, have each player read and sign the [participant consent form](consent-form.md). Separately, a human session is only saved if the participant typed `yes` at the recorder's prompt, and sessions without recorded consent are refused when loading. That flag records the prompt, not a full informed-consent process, so obtain and document consent separately and honor withdrawal and deletion.
- **Automated sessions** are generated offline by `synth`: fixed-delay macros, random-timing jitter, smooth constant-rate paths and human-shaped minimum-jerk strokes. Never run automation against a game or third-party service.
- Never commit recordings or models. `private/`, `data/`, `*.jsonl` and `model.json` are git-ignored.

## 2. Evaluate

```powershell
py -m pulse.evaluate --root private\data --scorer hybrid --target-far 0.01
```

- Participants are split into separate groups for training, setting the threshold and testing. Synthetic bots are split by type, so every test bot type is one the model never saw.
- The report gives the false acceptance rate (bots accepted), the false rejection rate (humans rejected), coverage (windows with enough input to score), the worst single participant's rejection rate, and false acceptance by bot type.
- Scorers: `regularity` (simple baseline), `logistic` (model alone) and `hybrid` (model plus rules; recommended).
- You need human sessions from at least two participants, and ideally many more. Windows from the same person are correlated, so report results per participant as well.

## 3. Train and use a model

```powershell
py -m pulse.model train   --root private\data --out private\model.json
py -m pulse.model inspect --model private\model.json
py -m pulse.desktop --model private\model.json
```

The model scores each window by how far its features are from typical human values, in either direction, using sign-constrained logistic regression. The hybrid scorer gives 0 to windows with machine-regular timing, values far outside anything seen from people, or software-injected input. Windows with too little input are not scored.

## Limitations

- On simulated players, human-shaped bots are still accepted about 39% of the time, and catching them costs rejected humans. Simulated results are not real-world performance.
- Real mice report at very regular rates, so the regularity rule may flag real players. Check this on real recordings first.
- Trackpads, controllers, accessibility tools and unusual play styles may be scored as atypical. Test across hardware and accessibility conditions before any pilot.
- A compromised client can send anything. Signed attestations (`pulse.session_attestation`) show which device sent a window and that it is recent, not that the sensor data is genuine.

Before any pilot: gather consented data across many people and devices, freeze thresholds on a validation split, test on untouched participants and new script families, and review privacy and misuse risks.
