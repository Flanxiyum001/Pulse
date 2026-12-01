# Launch checklist

The code for a developer preview is in place. A **public launch** (publishing the package, opening the server to other organizations, or announcing it) should wait until every gate below is met. Each gate exists because a launch that skips it would make claims Pulse can't back up yet, or would put players at risk.

For study coordination, evidence requirements and audit scope, see [field study and independent audit handoff](field-study-audit-handoff.md). Passing automated CI is not a substitute for either gate.

## Gate 1: It works on real hardware
- [ ] `pulse-desktop` and `pulse-record` pass the manual checklist in [windows-setup.md](windows-setup.md) on at least 3 different Windows PCs.
- [ ] Mouse movement is captured in at least 2 games that lock the cursor.
- [ ] CPU and memory use while capturing are measured and written down.

## Gate 2: It works on real people
- [ ] Consented recordings from at least 30 held-out players (plus separate training/calibration cohorts), across several devices, including trackpad, high-polling-rate mouse and at least one accessibility setup. Use the [consent form](consent-form.md).
- [ ] The [preregistered beta evaluator](beta-validation.md) on held-out players, devices and bot types meets targets agreed in advance, for example:
  - false acceptance of unseen bot types ≤ [5]%
  - human false rejection ≤ [2]%
  - worst single participant's false rejection ≤ [10]%
- [ ] Thresholds are frozen before the final test set is scored, and the results are written up, including failures, coverage, group uncertainty and independent review.
- [ ] Human-like (minimum-jerk) bots and replayed real input are tested, with results reported honestly.

## Gate 3: Security
- [x] Asymmetric (Ed25519) device keys, so the server never holds signing secrets.
- [ ] TPM signing is validated on physical devices, non-exportability and remote EK/AK provenance independently verified, and trusted capture limitations documented.
- [ ] The server runs only behind TLS, and has rate limiting on `/v1/challenges` and `/v1/verify`.
- [ ] An independent security review of the client, server and attestation protocol is done.
- [ ] A threat model is written down, including modified clients, hardware input devices and replay.

## Gate 4: Privacy and legal
- [ ] A license is chosen (the repo currently has none, which means nobody else may legally use the code).
- [ ] A privacy policy and data-processing terms are in place for organizations using the server.
- [ ] Legal review covers minors and EU/UK players.
- [ ] The data deletion process is tested end to end.

## Gate 5: Product
- [ ] Documentation is reviewed by an outside developer who integrates the SDK from scratch.
- [ ] Clear wording everywhere: "evidence for review", never "verified human" or "bot-proof".
- [ ] A support and appeal path exists for players who are flagged.
- [ ] A pilot with 1–2 friendly organizers runs in review-only mode, with no automatic actions.

## Publishing (only after the gates)
- [ ] Remove the `Private :: Do Not Upload` classifier from `pyproject.toml`. PyPI rejects packages that have it, which prevents an accidental upload.
- [ ] Bump the version (e.g. `1.0.0`), update `CHANGELOG.md`, tag the release and publish.
