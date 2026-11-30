# Pulse

**Human presence. In real time.**

Pulse is an early-stage research and engineering project exploring privacy-preserving, continuous human-presence verification for online sessions. We're starting with competitive esports and Discord-based tournament communities, with a planned pilot through Arise Esports.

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
- [ ] Phase 5: Opt-in Arise Esports pilot and independent organizer feedback.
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

## Contributing

Open an issue to discuss experiments, architecture or security concerns. Do not submit personal input traces, credentials or private participant data to this public repository. A software license and contribution policy have not yet been selected; do not assume open-source licensing.

---

**Pulse — Don't just detect the fake. Verify evidence of human presence.**
