# Changelog

## 0.9.0a1 — private release candidate (unreleased)

- Preserve protocol v2 server-scored signed aggregate evidence; add scoped participant credentials and bounded consent-based pilot CLI.
- Harden Python SDK transport and add private wheel/sdist CI on Windows and Linux.
- Include preregistered beta validation and explicit launch blockers. No field validation, public deployment or package publication.

## 0.3.0a1 — developer preview (unreleased)

- **Session attestation protocol v2:** devices sign their window summary instead of a self-computed label and score, and the verification API scores the signed evidence itself. v1 claim envelopes are rejected.
- **One verification server:** `pulse.verification_api` (Ed25519, SQLite, admin/service tokens, strict JSON) now returns a server-side `assessment` with the policy fingerprint, and is installed as `pulse-server`. Removed the HMAC `pulse.attestation` and the duplicate `pulse.server`.
- **SDK** (`pulse.sdk`): `LiveCapture` for device capture, `DeviceKey` (generate, encrypted save/load, sign) and `PulseAPI` for backend calls.
- Packaging (`pyproject.toml`) with `pulse-*` commands and an `attestation` extra for `cryptography`. Publishing is blocked until the launch checklist is complete.
- Docs: SDK guide, launch checklist and participant consent form. CI runs the full test suite on pull requests.

## 0.2 — combined package

- Merged the research toolkit into `pulse/`: Raw Input recorder, keystroke and mouse-path features, dataset tools, held-out evaluation and the hybrid model. The desktop app now uses Raw Input.

## 0.1 — initial prototype

- Opt-in Windows desktop diagnostics and an offline mouse-motion feature baseline.
