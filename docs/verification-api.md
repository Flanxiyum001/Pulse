# Pulse verification API

Local research service, not a public production endpoint. The API validates an enrolled key's signature, authorized session, challenge freshness and single-use consumption, then scores the signed window evidence with the loaded model. It does not verify that a human is present, that sensors were genuine or that a classifier is accurate. The [SDK guide](sdk.md) shows the end-to-end flow.

## Start

Python 3.10+, install `requirements-attestation.txt`. Create a private directory with owner-only permissions; store the database there. Set two **distinct** randomly generated secrets (e.g. generate each with `python -c "import secrets; print(secrets.token_urlsafe(32))"`), using your shell's environment or a secrets manager, not source control.

- `PULSE_ADMIN_TOKEN`: trusted enrollment, revocation and session administration.
- `PULSE_SERVICE_TOKEN`: trusted application backend issuing challenges and verifying envelopes. Never embed either token in a desktop app or public frontend.

```bash
python -m pulse.verification_api --db private/verification.db --port 8080 \
    --model private/model.json --threshold 0.5
```

Without `--model`, assessments are `not_scored`. Loopback only, HTTP/1.0, JSON POST, bearer authorization, maximum request body 16384 bytes. All routes use `Authorization: Bearer TOKEN` and `Content-Type: application/json`. No CORS, network exposure or remote deployment is configured.

## Endpoints

| Path | Role | JSON fields | Success |
| --- | --- | --- | --- |
| /v1/keys | Admin | public_key (64 lowercase hex chars) | 201 key_id |
| /v1/keys/revoke | Admin | key_id | 200 ok |
| /v1/sessions | Admin | session_id, key_id | 201 authorized |
| /v1/sessions/close | Admin | session_id | 200 ok |
| /v1/challenges | Service | session_id, key_id | 201 challenge |
| /v1/verify | Service | session_id, key_id, envelope | 200 valid, reason, assessment |

An authorized backend must establish account/session ownership independently. The admin explicitly creates a unique opaque session ID bound to an enrolled key; closed sessions cannot be reused. Keys cannot be reactivated after revocation. Generate a new key for rotation. The service token authorizes all registered sessions, so this is a single trusted service boundary, not multi-tenant authorization.

Generate an Ed25519 client key locally, enroll only its raw public key hex through the administrator, authorize an opaque session, then request a challenge via the trusted service. Pass the returned challenge to the device, which signs it with one window summary (`DeviceKey.sign(challenge, window)`). Submit the returned envelope together with the independently established session and key IDs to /v1/verify. A valid response is `{"valid":true,"reason":"ok","assessment":{"result":...,"score_bps":...,"policy_sha256":...}}`; `assessment` is null whenever `valid` is false, and a second submission of the same envelope returns valid false. Do not treat a 200 response alone as acceptance. See the [SDK guide](sdk.md) for the meaning of each `result`.

Errors use `{"error":"reason"}`: 400 invalid schema, 401 credential mismatch, 403 unauthorized context, 404 unknown route/key/session, 409 existing session/revoked key, 411 missing length, 413 oversized body, 415 non-JSON, 429 challenge capacity, 503 storage/unavailable. Invalid signature/expired/used challenges return 200 valid false. Never retry a consumed challenge; request a fresh one.

## Persistence and threat model

SQLite serializes write transactions with BEGIN IMMEDIATE. Enrollment, session authorization, revocation and pending challenges persist across restarts. Verification checks the exact stored challenge and signature and consumes the nonce in one transaction; a second worker using the same database cannot accept it twice. Window summaries are scored in memory; no behavioral features, signatures or private keys are persisted. For explicitly registered tournament players only, the latest *server-computed* label (`human_like`, `needs_review` or `uncertain`), server timestamp and receipt sequence are kept, in the same transaction that consumes the challenge; unregistered sessions keep nothing. See [tournament dashboard](tournament-dashboard.md). Key/session metadata remains until operator-managed deletion; do not expose the database or restore old snapshots containing live challenges. Use a trustworthy synchronized server clock: expiration uses wall time across processes, and clock rollback or restoring an old database can undermine freshness. Database files and backups need restricted access.

Default TTL 30 seconds, at most four pending challenges per session and 4096 globally; stale entries are pruned on challenge issuance. Revocation and close delete pending challenges. No public key ownership check beyond the signed challenge; enrollment trust is the administrator's responsibility. Keys and sessions accumulate; define retention before deployment. A compromised client can't choose its own score, but can sign fabricated window summaries. No hardware attestation, approved-policy enforcement, TLS, per-tenant access controls, or full request-rate limiting is included. The single-threaded loopback HTTP server has an idle socket timeout, not a total request deadline; use only in a trusted local environment. Before deployment, add a hardened TLS/auth gateway, identity-based session authorization, rate limits, durable backup/recovery and clock policy, policy allowlist, retention, monitoring, and independent security review.

## Tests

```bash
python -m unittest discover -s tests -p test_verification_api.py -v
```

Test cases cover persistence, concurrent connections, replay, tampering, expiry, binding, revocation, closed sessions, capacity, duplicate JSON and HTTP role separation.

## Participant preview endpoints (v2 evidence)

Administrator POST `/v1/participant/token` with `session_id`, `key_id` mints/rotates a two-hour scoped token. Participant POST `/v1/participant/challenges` and `/v1/participant/verify` use that token and the same bodies as service routes. Verification returns the existing v2 server assessment. Rotation clears pending challenges; session close, key revocation and roster withdrawal invalidate the credential. Only token digests are persisted. The reference server remains loopback-only.

## P-256 enrollment preview

Administrator-only POST `/v1/keys/p256` accepts `public_key` as a validated uncompressed P-256 point (130 hex characters). Existing Ed25519 enrollment is unchanged. The verifier chooses the algorithm from the enrolled key; a valid P-256 signature does not prove TPM provenance. See [TPM signing](tpm-signing.md).
