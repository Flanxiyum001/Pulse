# Pulse

**Human presence. In real time.**

Pulse is an early-stage research and engineering project exploring privacy-preserving, continuous human-presence verification for online sessions. We're starting with competitive esports and Discord-based tournament communities.

## Why Pulse?

Authentication verifies a login, not necessarily the activity that follows it. Pulse aims to give applications an additional, session-level signal about physical interaction, without requiring cameras or collecting message contents.

## What we are building

1. A consent-based desktop client that derives timing and movement features locally.
2. A behavioral model that estimates whether observed input is consistent with live physical interaction.
3. Fresh, device-bound signed session attestations with replay protection.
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
- [ ] Phase 6: API and developer SDK after validation.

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

Pre-alpha. No production verification, validated real-world classifier, security audit or live integration exists yet. An experimental aggregate-based classifier, local training/evaluation CLI and optional desktop inference are implemented; no participant dataset or trained model is bundled. The offline feature baseline and experimental Windows live diagnostics are implemented. The live Windows collector has not yet been manually validated. Python 3.10+ is the research environment.

See [Windows setup and manual verification](docs/windows-setup.md) to try the opt-in desktop prototype. Run the platform-independent tests with `python -m unittest discover -s tests -v`.

See [behavioral intelligence setup and limitations](docs/behavioral-intelligence.md) for v0.2.

### Research toolkit (`research/`)

A dependency-free, standard-library research pipeline for recording, labeling, training and evaluating on held-out participants:


- `research/features.py` — mouse-motion timing and step features.
- `research/keystroke.py` — keystroke dwell, flight and rollover features, with no key identity.
- `research/baseline.py` — a naive "too regular" scripted-input baseline for later comparisons. It is not a detector.
- `research/attestation.py` — signed, nonce-bound, single-use session attestations (HMAC placeholder for hardware-backed keys).
- `research/recorder.py` — consent-based Windows recorder (Raw Input). It writes only 5-second feature summaries to a local JSONL file and never key identities, text or cursor positions. Input that was synthesized in software is counted separately and excluded from the features.

Record a session on Windows (stop with Ctrl+C):

```
python -m research.recorder --out session.jsonl --minutes 10
```

- `research/dataset.py` — records labeled sessions with pseudonymous participant IDs (`P01`) and generates automated comparison sessions (fixed-delay macro, jittered bot, smooth aim paths).
- `research/evaluate.py` — splits data by participant, so the same person never appears in both the tuning and test groups. It tunes a threshold to a target false acceptance rate, then reports false acceptance, false rejection, coverage, the worst single participant's rejection rate and false acceptance by bot type.

Dataset workflow (recordings stay local; `data/` is git-ignored):

```
python -m research.dataset record --participant P01 --device desk-pc --condition ranked --minutes 10
python -m research.dataset synth --sessions 3 --minutes 5
python -m research.dataset list
python -m research.evaluate --target-far 0.01
```

- `research/model.py` — a trainable model that measures how far each window is from typical human values, in either direction, so being unusual can only lower a score. It skips windows with too little input instead of guessing, and `explain` shows which features drove a score. `HybridScorer` adds two checks that don't depend on training: machine-regular timing and values far outside anything seen from people both score 0.
- Path features (`summarize_path`) describe the shape of mouse movement within a window: step-to-step smoothness, turn angles, speeding up and slowing down along a stroke, and small corrective movements. No positions are stored.

Train and measure the model:

```
python -m research.model train --out model.json
python -m research.model inspect --model model.json
python -m research.evaluate --scorer hybrid --target-far 0.01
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

## Contributing

Open an issue to discuss experiments, architecture or security concerns. Do not submit personal input traces, credentials or private participant data to this public repository. A software license and contribution policy have not yet been selected; do not assume open-source licensing.

---

**Pulse — Don't just detect the fake. Verify evidence of human presence.**
