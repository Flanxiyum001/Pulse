# Pulse SDK (developer preview 0.3.0a1)

> **Preview status:** Pulse has not been validated on real players. Its assessments are experimental evidence for human review. They are not proof that someone is human, and they must not trigger automatic bans, account locks or payouts. APIs may change before 1.0.

## How it fits together

```text
Player's Windows PC                Your backend                     Pulse verification API
-------------------                ------------                     ----------------------
                                   PulseAPI.challenge  ------------> POST /v1/challenges
                        <--------- challenge
LiveCapture.next_window()
DeviceKey.sign(challenge, window)
                        ---------> envelope
                                   PulseAPI.verify  ---------------> POST /v1/verify
                                                                     checks key, session, nonce,
                                                                     signature (one transaction),
                                                     <-------------- then scores the window itself
```

- **The device never reports a score.** It signs the challenge together with its raw window summary (aggregate timing only: no keys, text or positions), and the API scores it. A modified client can't simply sign a "human" result.
- **Data minimization trade-off:** the API therefore receives window summaries. It scores them in memory and doesn't store them.
- **A modified client can still sign made-up summaries.** A valid signature shows which enrolled key signed the evidence for a fresh challenge, not that the input was genuine.
- **Tokens stay on your backend.** The admin and service tokens must never ship inside a desktop app. Devices only hold their own private key.

## Install

Python 3.10+. Capture, recording and the model are standard library only. Signing and the API need `cryptography`:

```bash
pip install ".[attestation]"
```

## Run the verification API

```bash
export PULSE_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export PULSE_SERVICE_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
pulse-server --db private/verification.db --model private/model.json --threshold 0.5
```

It listens on loopback only and handles one request at a time. Put a TLS-terminating reverse proxy with rate limiting in front of it before exposing it. Without `--model`, signatures are still checked and every assessment is `not_scored`. Full details: [verification API](verification-api.md) and [protocol](session-attestation.md).

## Set up a device (once per install)

```python
from pulse.sdk import DeviceKey

key = DeviceKey.generate()                       # on the player's PC
key.save("pulse-device.pem", password=...)       # encrypted, owner-only file
send_to_backend(key.public_key_hex)              # public key only
```

On your backend, with the admin token:

```python
from pulse.sdk import PulseAPI
admin = PulseAPI("https://pulse.internal.example", ADMIN_TOKEN)
key_id = admin.enroll_key(public_key_hex)        # once per device
admin.authorize_session("match-123", key_id)     # once per match/session
```

## During a session

Device side (only after the player consented in your UI, with capture visibly on):

```python
from pulse.sdk import DeviceKey, LiveCapture

key = DeviceKey.load("pulse-device.pem", password=...)
with LiveCapture() as capture:
    while match_running():
        window = capture.next_window()           # ~5 s
        challenge = backend.get_challenge()      # your own channel
        backend.submit(key.sign(challenge, window))
```

Backend side, with the service token:

```python
service = PulseAPI("https://pulse.internal.example", SERVICE_TOKEN)
challenge = service.challenge("match-123", key_id)      # hand to the device
result = service.verify("match-123", key_id, envelope)  # from the device
```

`result` looks like `{"valid": true, "reason": "ok", "assessment": {"result": "...", "score_bps": 8123, "policy_sha256": "..."}}`. `assessment` is `null` whenever `valid` is false.

| `assessment.result` | Meaning | Suggested handling |
|---|---|---|
| `consistent_with_live_input` | Score above threshold | No action |
| `needs_review` | Below threshold, machine-regular, out of range or software-injected input | Queue for a person to review with other context |
| `insufficient_input` | Too little input to judge (idle, menus) | Ignore |
| `not_scored` | API has no model loaded | Ignore |
| `invalid_window` | Window could not be scored | Log; check client version |

`policy_sha256` identifies the exact model and threshold that produced the score, so decisions can be audited later.

Failed requests raise `PulseError`, with `.status` and `.reason` (for example `403 session_not_authorized` or `429 challenge_capacity`). Treat errors as "no evidence", not as a failed check. Close sessions with `admin.close_session(...)` when the match ends.

## Integration rules

1. Get clear opt-in consent and show when capture is running. See the [consent form](consent-form.md).
2. Never act on a single window. Look at trends across a session, together with other evidence.
3. Give people a way to appeal. Trackpads, controllers and accessibility tools can score as atypical.
4. Send window summaries only to your own Pulse API, and don't log them.

## Scoped participant preview

The administrator can mint a two-hour session credential with `admin.mint_participant(session_id, key_id)`. `ParticipantClient` accepts that token and a local `DeviceKey`, requests a v2 challenge, signs aggregate evidence and submits it with explicit consent. No global token is required on the participant PC. See [private release dry run](release-readiness.md). HTTPS validates certificates; the reference server is still loopback-only. This is not the old v1 claim protocol.
