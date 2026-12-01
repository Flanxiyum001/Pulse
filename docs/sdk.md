# Legacy HMAC SDK and verification server (developer preview)

> New integrations: use the [Ed25519 Python and TypeScript SDKs](developer-sdk.md). This separate legacy path is not the hardened gateway and must not be deployed publicly.

> **Preview status:** Pulse has not been validated on real players. Its scores are experimental evidence for human review. They are not proof that someone is human, and they must not trigger automatic bans, account locks or payouts. APIs may change before 1.0.

## How it fits together

```text
Your Windows app                         Your backend
----------------                         ------------
LiveCapture  -- 5 s window summary -->   PulseClient.verify_window
                                            | 1. POST /v1/nonce
                                            | 2. sign summary + nonce (device key)
                                            v 3. POST /v1/verify
                                         Pulse server: checks signature,
                                         freshness and single use, then
                                         scores the summary itself
```

The device never reports its own score. It signs the raw window summary and the server scores it, so a modified client can't simply claim a good result. A modified client *can* still sign made-up summaries: signatures prove which enrolled device sent a window, and that it was sent recently, not that the input was genuine.

## Install

Python 3.10+, no dependencies. Until there is a public release, install from a checkout:

```bash
pip install .
```

This provides `pulse-desktop`, `pulse-record`, `pulse-dataset`, `pulse-model`, `pulse-evaluate` and `pulse-server`.

## Run the server

```bash
export PULSE_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
pulse-server --model private/model.json --threshold 0.5 --devices private/devices.json
```

- It listens on `127.0.0.1:8787` over plain HTTP. **Put it behind a reverse proxy that terminates TLS** (Caddy, nginx or similar) before exposing it.
- `devices.json` holds device secrets. Keep it out of git (the `private/` folder is ignored) and back it up securely.
- Without `--model`, signatures are still verified, and every assessment comes back as `not_scored`.

## Enroll a device

Do this once per installed client, from your backend, using the admin token:

```bash
curl -X POST http://127.0.0.1:8787/v1/devices -H "Authorization: Bearer $PULSE_ADMIN_TOKEN"
# {"device_id": "dev_…", "key": "<64 hex chars>"}
```

Deliver the key to that client over a secure channel and store it in the OS credential store, not in plain files. Revoke with `DELETE /v1/devices/<id>`.

## Use the SDK in a client

```python
from pulse.sdk import LiveCapture, PulseClient, PulseError

client = PulseClient("https://pulse.example.com", device_id, device_key)

# Only start after the user agreed in your UI, and show that capture is on.
with LiveCapture() as capture:
    while match_running():
        window = capture.next_window()          # ~5 s, no keys/text/positions
        try:
            result = client.verify_window(window, session_id="match-123")
        except PulseError:
            continue                            # treat as "no evidence", not failure
        flag_for_review_if(result)
```

## API reference

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/v1/health` | | `{"status","version","model_loaded"}` |
| POST | `/v1/devices` (admin) | `{"device_id"?}` | `201 {"device_id","key"}` |
| DELETE | `/v1/devices/<id>` (admin) | | `{"revoked": bool}` |
| POST | `/v1/nonce` | `{"session_id"}` | `{"nonce","expires_in_s"}` |
| POST | `/v1/verify` | attestation | `{"valid","reason","assessment"}` |

`reason` is one of: `ok`, `malformed`, `unsupported_version`, `unknown_device`, `bad_signature`, `unknown_or_used_nonce`, `session_mismatch`, `stale`.

`assessment` is `null` unless `valid` is true. Otherwise `{"score", "threshold", "result"}`, where `result` is one of:

| Result | Meaning | Suggested handling |
|---|---|---|
| `consistent_with_live_input` | Score above threshold | No action |
| `needs_review` | Below threshold, machine-regular, out of range or software-injected input | Queue for a human to look at with other context |
| `insufficient_input` | Too little input to judge (idle, menus) | Ignore |
| `not_scored` | Server has no model loaded | Ignore |
| `invalid_window` | Summary could not be scored | Log; check client version |

Nonces expire after 30 seconds and work once each. Session IDs and device IDs are 1–64 letters, digits, `-` or `_`.

## Integration rules

1. Get clear opt-in consent and show when capture is running. See the [consent form](consent-form.md).
2. Never act on a single window. Look at trends across a session, together with other evidence.
3. Give people a way to appeal, and remember that trackpads, controllers and accessibility tools can score as atypical.
4. Don't send window summaries anywhere except your own Pulse server.
