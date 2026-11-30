# Independent pilot readiness (v0.6)

No existing organization, participants or tournament are assumed. This is a **single-PC, review-only dry run** for the Ed25519 verification path. It is not a completed field pilot. Do not use it to make eligibility or disciplinary decisions.

## Local end-to-end setup

Install requirements-attestation.txt, create an owner-only private directory, and start the verification API and organizer dashboard as described in [dashboard setup](tournament-dashboard.md). All components use localhost. Do not expose the HTTP services to other computers. Existing HMAC SDK/server are separate research paths; this pilot uses Ed25519 and the v0.4 API.

1. Generate a software signing key on the test PC:

```bash
python -m pulse.pilot_client keygen --key private/pilot-key.pem
```

Choose a strong passphrase when prompted. The command refuses to overwrite an existing key; the printed public key is safe to enroll. Restrict directory permissions (including Windows ACLs). Do not upload the private key. It is encrypted at rest, not hardware-backed.

2. In a trusted operator terminal, provision the key and a unique session (replace PUBLIC_KEY with the printed public key):

```bash
python -m pulse.pilot_client provision --public-key PUBLIC_KEY --session pilot-01
```

The tool prompts privately for the administrator token and prints a session-scoped token. It calls the administrator enrollment, session authorization and credential endpoints. If provisioning stops after session creation, retry with --rotate once you have confirmed the session is bound to the correct key. Never share the global administrator token.

3. In the dashboard, create an opaque test tournament and register the test player/session only after consent. Copy the scoped token privately for the client prompt. A new mint (use --rotate) invalidates outstanding challenges; token hashes are stored in SQLite and expire after two hours. Session closure or key revocation blocks access. Do not log or screenshot secrets.

4. On Windows, run:

```bash
python -m pulse.pilot_client run --key private/pilot-key.pem --session pilot-01 --windows 12
```

The terminal displays the disclosure and requires typed consent. Enter the scoped token and key passphrase when prompted. Capture is visible, bounded to 1–120 five-second windows, and stopped on Ctrl+C, completion or submission failure. In-flight requests may finish before the process exits; the organizer can close the session to invalidate future use. No raw window is sent. Without a trained model, claims are explicitly uncertain and use a fixed no-model policy digest. Optionally pass --model private/model.json to use an experimental HybridScorer. Neither mode proves human presence.

5. Refresh the dashboard: the roster should transition from awaiting to recent after the first accepted signed claim. Stop capture and confirm it becomes stale after 60 seconds. Use Withdraw / close to delete roster evidence and close the session. Confirm further submissions fail. Discord summary publication is optional and must remain disabled unless explicitly consented and approved.

## Pilot acceptance checklist (not yet executed on hardware)

- [ ] Test consent refusal, visible active status, Ctrl+C, bounded completion and service failure cleanup.
- [ ] Test the same workflow with real Windows Raw Input, including cursor-lock games with permission.
- [ ] Verify network payloads contain only challenge, minimal claim and signature; no key identities, text, raw windows or private key.
- [ ] Verify scoped credential cannot act on another session or call administrator/service endpoints.
- [ ] Measure CPU, RAM, latency, coverage and failures on at least three hardware configurations.
- [ ] Test consent withdrawal, expiry, credential rotation, key revocation and retention/deletion.
- [ ] Before recruiting independent volunteers, document consent, age eligibility, contact and withdrawal process, data retention and review-only protocol. No existing player base is presumed.
- [ ] Collect consented labeled data separately using the research dataset workflow. Freeze a validation plan before evaluation; hold out participants, hardware and bot families. Report false acceptance, false rejection, abstention and subgroup results. No production threshold until evidence supports it.

## Security limits

Single-machine loopback only. No TLS or remotely hosted pilot is configured. The scoped credential can access only its authorized active session, but a compromised client can fabricate signed claims. No trusted capture, TPM, approved policy allowlist or independent security review yet. Credential expiry depends on wall-clock integrity; old database snapshots may undermine freshness. There is no automatic ban or public verification badge. Do not recruit or deploy remotely until the launch checklist gates and privacy/security review are satisfied.
