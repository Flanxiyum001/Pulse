# Changelog

## 0.3.0a1 — developer preview (unreleased)

- Added the client SDK (`pulse.sdk`): `LiveCapture` for consent-gated Windows capture, and `PulseClient` for signing window summaries and verifying them with a server.
- Added the verification server (`pulse.server`): device enrollment and revocation, nonces, signature/freshness/replay checks and server-side scoring. Standard library only.
- The attestation verifier now supports enrollment, revocation, a cap on pending nonces and thread safety.
- Added packaging (`pyproject.toml`) with `pulse-*` command-line tools. Publishing is blocked until the launch checklist is complete.
- Added docs: SDK guide, launch checklist and participant consent form.

## 0.2 — combined package

- Merged the research toolkit into `pulse/`: Raw Input recorder, keystroke and mouse-path features, dataset tools, held-out evaluation and the hybrid model. The desktop app now uses Raw Input.

## 0.1 — initial prototype

- Opt-in Windows desktop diagnostics and an offline mouse-motion feature baseline.
