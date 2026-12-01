# Release readiness — private preview candidate

This branch consolidates the **current protocol v2** implementation with the beta toolkit and scoped participant flow. It does not restore v1 claim signing, the old TypeScript SDK, or the old v1 container gateway. Those feature-branch implementations are incompatible with main's server-side window scoring. They require separate v2 integration and testing. No tag, public release, installer signing, cloud deployment or registry publication is authorized.

## Build and test

Python 3.10+; from a clean checkout:

```bash
python -m pip install build ".[attestation]"
python -m unittest discover -s tests -v
python -m build
python -m release.check_packages
python -m release.smoke_package
```

The CI matrix tests Windows and Linux on Python 3.10 and 3.12, builds wheel/sdist, inspects package contents and installs the wheel into an isolated environment to exercise installed CLI help and a cryptographic demo. It does not test actual Windows Raw Input hardware, GUI behavior or a standalone EXE. The package remains private (Private :: Do Not Upload). Do not publish it or remove that classifier. Packaging dependencies are not fully pinned; release reproducibility, license selection, signing and supply-chain review are outstanding.

## Single-PC v2 participant dry run

Set distinct random admin/service tokens and start the loopback server using [SDK setup](sdk.md). Use an owner-only private directory. On the participant machine generate an encrypted key:

```bash
pulse-pilot keygen --key private/device.pem
```

Using the trusted administrator SDK, enroll the printed public key, authorize a new opaque session, and mint a two-hour token:

```python
admin = PulseAPI("http://127.0.0.1:8080", admin_token)
kid = admin.enroll_key(public_key_hex)
admin.authorize_session("dry-run-01", kid)
credential = admin.mint_participant("dry-run-01", kid)["token"]
```

Never log the credential or give participants global tokens. Register the session in the local dashboard with consent if you want receipt visibility. Then on Windows:

```bash
pulse-pilot run --key private/device.pem --session dry-run-01 --windows 12
```

The client prompts for explicit consent, passphrase and scoped token. It signs v2 aggregate windows and the API scores them itself. Unlike the superseded v1 design, **aggregate input statistics are transmitted**, not only the computed label. The API does not intentionally persist the window; the registered roster stores the latest assessment label and time. No raw input histories or typed text are intentionally collected. Stop before sensitive activity; Ctrl+C or failure ends capture. The token is hashed at rest, bound to one session and revoked on closure; minting a replacement invalidates pending challenges.

Remote HTTPS transport verifies certificate and hostname and does not follow redirects. Local HTTP is explicitly allowed for the pilot; do not use it across machines. The loopback reference server is not a public production deployment.

## Release decision

All of the following remain blockers for a public release:

- Real Windows hardware testing and independent beta validation with the frozen protocol; no invented accuracy or participants.
- Independent security/privacy review, hardware-backed keys, strict nested evidence schema review and trusted capture limitations.
- v2 hardened TLS gateway, rate limits, deployment recovery, multi-tenant authorization and credential lifecycle testing.
- v2 cross-language SDK compatibility (floating-point canonicalization needs a specified portable encoding), and independent developer testing.
- License, privacy terms, withdrawal/deletion rehearsal, accessibility and support policy.
- Signed Windows installer or equivalent distribution and release provenance, dependency pinning/scanning and operational incident plan.

Passing package CI does not clear these gates. Review [launch checklist](launch-checklist.md) and [beta validation](beta-validation.md). The owner decides when to merge; a separate explicit release approval is required to publish. No organizational partner is assumed.
