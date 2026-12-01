# Pulse

**Human presence. In real time.**

Pulse is an early-stage research and engineering project exploring privacy-preserving, continuous human-presence verification for online sessions. We're starting with competitive esports and Discord-based tournament communities.

## Why Pulse?

Authentication verifies a login, not necessarily the activity that follows it. Pulse aims to give applications an additional, session-level signal about physical interaction, without requiring cameras or collecting message contents.

## What we are building

1. A consent-based desktop client that derives timing and movement features locally.
2. A behavioral model that estimates whether observed input is consistent with live physical interaction.
3. Fresh, key-bound signed session attestations with replay protection; hardware-backed device binding is planned.
4. An organizer dashboard and opt-in Discord integration for tournament review.

Pulse is not an identity proof, a guarantee of human authorship, or proof that a player is not using AI assistance. It is not a replacement for existing anti-cheat or authentication systems. Synthetic input, compromised clients, device differences, inactivity and accessibility tools can undermine its signals. Uncertain sessions should be reviewed, not automatically punished.

## Architecture (planned)

```text
Opt-in input collection
         |
Local feature extraction
         |
Behavioral model + signal quality
         |
Signed session attestation
         |
Verification API
         |
Tournament dashboard / Discord integration
```

## Development roadmap

- [ ] Phase 0: Threat model, consent design and validation protocol.
- [ ] Phase 1: Local input feature extraction and Windows collector.
- [ ] Phase 2: Labeled human and automated datasets; baseline evaluation.
- [ ] Phase 3: Session signing, freshness and replay protection.
- [ ] Phase 4: Tournament dashboard and authorized Discord integration.
- [ ] Phase 5: Opt-in community pilot and independent organizer feedback.
- [ ] Phase 6: API and developer SDK after validation (developer preview built; public release gated on the [launch checklist](docs/launch-checklist.md)).

## MVP success criteria

Measure false acceptance and false rejection rates on held-out participants and devices; compare against simple baselines and scripted/replayed inputs; report coverage, uncertainty, resource usage, and accessibility impacts. Define acceptable thresholds with pilot organizers before using scores in decisions.

## Privacy and security principles

- Explicit opt-in, visible monitoring status and the ability to stop.
- No typed text, key identities, microphone audio, webcam footage or screenshots collected in the MVP.
- Derive aggregate features on-device; avoid transmitting raw input traces.
- Minimize retention and provide participant deletion controls before a pilot.
- Treat signatures as evidence of origin and freshness, not proof that sensor data is genuine.
- Use official platform APIs and do not automate ordinary Discord user accounts.

## Status

Pre-alpha. No production verification, validated real-world classifier, security audit or live integration exists yet. Everything lives in `pulse/` (Python 3.10+); the capture and research toolkit remains standard-library-only, while asymmetric attestation requires cryptography. The Windows capture code has not yet been validated on real hardware, and no participant dataset or trained model is bundled.

- [Windows setup and manual verification](docs/windows-setup.md): desktop app and recorder.
- [Model, dataset and evaluation](docs/behavioral-intelligence.md): recording, training and limitations.
- [SDK and verification server](docs/sdk.md): developer preview for integrating Pulse into apps.
- [Launch checklist](docs/launch-checklist.md): what has to be true before a public release.
- [Participant consent form](docs/consent-form.md): template for recording sessions.

Install `requirements-attestation.txt` for asymmetric signing, then run the tests with `python -m unittest discover -s tests -v`.

### Package layout (`pulse/`)


- `pulse/features.py` — mouse-motion timing and step features.
- `pulse/keystroke.py` — keystroke dwell, flight and rollover features, with no key identity.
- `pulse/baseline.py` — a naive "too regular" scripted-input baseline for later comparisons. It is not a detector.
- `pulse/session_attestation.py` — Ed25519 session attestations: the device signs a fresh, single-use challenge together with its window summary.
- `pulse/sdk.py` — SDK: `LiveCapture` (device capture), `DeviceKey` (device signing) and `PulseAPI` (backend client).
- `pulse/verification_api.py` — verification API (`pulse-server`): authenticated key and session management, SQLite-backed single-use challenges, signature checks and server-side scoring.
- `pulse/desktop.py` — desktop app with a consent checkbox, a visible ACTIVE/STOPPED status and live per-window summaries. It can optionally show an experimental model score, and it saves nothing to disk.
- `pulse/recorder.py` — consent-based Windows recorder (Raw Input). It writes only 5-second feature summaries to a local JSONL file and never key identities, text or cursor positions. Input that was synthesized in software is counted separately and excluded from the features.

Record a session on Windows (stop with Ctrl+C):

```
python -m pulse.recorder --out session.jsonl --minutes 10
```

- `pulse/dataset.py` — records labeled sessions with pseudonymous participant IDs (`P01`) and generates automated comparison sessions (fixed-delay macro, jittered bot, smooth aim paths).
- `pulse/evaluate.py` — splits data by participant, so the same person never appears in both the tuning and test groups. It tunes a threshold to a target false acceptance rate, then reports false acceptance, false rejection, coverage, the worst single participant's rejection rate and false acceptance by bot type.

Dataset workflow (recordings stay local; `data/` is git-ignored):

```
python -m pulse.dataset record --participant P01 --device desk-pc --condition ranked --minutes 10
python -m pulse.dataset synth --sessions 3 --minutes 5
python -m pulse.dataset list
python -m pulse.evaluate --target-far 0.01
```

- `pulse/model.py` — a trainable model that measures how far each window is from typical human values, in either direction, so being unusual can only lower a score. It skips windows with too little input instead of guessing, and `explain` shows which features drove a score. `HybridScorer` adds two checks that don't depend on training: machine-regular timing and values far outside anything seen from people both score 0.
- Path features (`summarize_path`) describe the shape of mouse movement within a window: step-to-step smoothness, turn angles, speeding up and slowing down along a stroke, and small corrective movements. No positions are stored.

Train and measure the model:

```
python -m pulse.model train --out model.json
python -m pulse.model inspect --model model.json
python -m pulse.evaluate --scorer hybrid --target-far 0.01
```

Evaluation needs human sessions from at least two participants. On test fixtures, the regularity baseline rejects fixed-delay macros but accepts 100% of jittered-bot windows. That is the floor a real model has to beat.

Fixture results (simulated players, not real data; bot types held out of training; 12 player splits; at most 5% of tuning bots accepted):

| Bot type (unseen) | Regularity | Logistic | Hybrid |
|---|---|---|---|
| Fixed-delay macro | 0% | 50% | 0% |
| Random-timing jitter | 50% | 26% | 0% |
| Smooth constant-rate paths | 0% | 50% | 0% |
| Human-shaped (minimum-jerk) | 57% | 100% | 39% |
| Humans rejected | 0% | 0% | 19% |

Bots that imitate human movement curves remain the hard case, and catching them costs rejected humans. These numbers only show the tools working. Real recordings are needed to know whether the features hold up: real mice report at very regular rates, and real players vary far more than the simulation.

### Session attestation and verification API

Devices sign a short-lived, single-use challenge together with their window summary using Ed25519, and the verification API scores that signed evidence itself, so a modified client can't sign its own score. See the [SDK guide](docs/sdk.md), [protocol](docs/session-attestation.md) and [API threat model](docs/verification-api.md). The optional P-256 hardware signing path is described below; actual TPM provenance and physical input authenticity remain unverified. No public deployment or proof-of-human guarantee is provided.

### Tournament dashboard and Discord summaries (v0.5)

An authenticated local organizer console manages consented player/session registration, freshness of accepted signed claims, manual receipt acknowledgement and consent withdrawal. A one-shot official Discord bot REST publisher sends aggregate tournament counts only after explicit operator action. See [setup and limitations](docs/tournament-dashboard.md). No live Discord deployment, player identity verification or automated enforcement is included.

### Independent beta validation (v0.9)

The offline preregistered evaluator freezes the hybrid model and calibration thresholds before independent participant/device/family holdout testing. It reports coverage, error rates and group-level uncertainty; no field data or validated detection results are supplied. See [beta protocol](docs/beta-validation.md) and the [launch checklist](docs/launch-checklist.md).

### Release readiness (private preview)

The v2 participant flow and packaging checks are consolidated with the beta toolkit. See [release candidate setup and blockers](docs/release-readiness.md). No public release is authorized.

Before collecting participant recordings, follow the [first physical Windows validation](docs/first-windows-validation.md). Hardware observations remain pending.

### Internal security review

See [findings and external assessor scope](docs/security-review.md). This is an internal code review, not an independent audit; public release remains blocked.

### Windows TPM signing preview

Optional P-256 signing through Windows Platform Crypto Provider, with no software fallback and compatibility with existing Ed25519 verification. Hardware validation and remote TPM provenance are pending. See [TPM setup and limits](docs/tpm-signing.md).

### Remote attestation and Windows distribution preview

The external attestation-authority relying party and Windows installer build/signing pipeline are available for review. No real authority or signing certificate is configured; see [setup and remaining gates](docs/attestation-installer.md).

### TPM authority integration preview

A narrow TPM2_Certify authority validates challenge-bound proofs from independently enrolled P-256 attestation keys and issues Pulse-compatible assertions. Real AK enrollment, Windows proof collection and physical testing remain required. See [authority setup](docs/tpm-authority.md).

### Field study and external audit handoff

Use [the handoff](docs/field-study-audit-handoff.md) to prepare the independently controlled study, collect evidence and commission an external review. No volunteers, field results or independent auditor are currently documented.

## Contributing

Open an issue to discuss experiments, architecture or security concerns. Do not submit personal input traces, credentials or private participant data to this public repository. A software license and contribution policy have not yet been selected; do not assume open-source licensing.

---

**Pulse — Don't just detect the fake. Verify evidence of human presence.**
