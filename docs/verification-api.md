# Pulse verification API (v0.4)

Local research service, not a public production endpoint. The API validates an enrolled key's signature, authorized session, challenge freshness and single-use consumption. It does not verify that a human is present, that sensors were genuine or that a classifier is accurate.

## Start

Python 3.10+, install `requirements-attestation.txt`. Create a private directory with owner-only permissions; store the database there. Set two **distinct** randomly generated secrets (e.g. generate each with `python -c "import secrets; print(secrets.token_urlsafe(32))"`), using your shell's environment or a secrets manager, not source control.

- `PULSE_ADMIN_TOKEN`: trusted enrollment, revocation and session administration.
- `PULSE_SERVICE_TOKEN`: trusted application backend issuing challenges and verifying envelopes. Never embed either token in a desktop app or public frontend.

```bash
python -m pulse.verification_api --db private/verification.db --port 8080
```

Loopback only, HTTP/1.0, JSON POST, bearer authorization, maximum request body 8192 bytes. All routes use `Authorization: Bearer TOKEN` and `Content-Type: application/json`. No CORS, network exposure or remote deployment is configured.

## Endpoints

| Path | Role | JSON fields | Success |
| --- | --- | --- | --- |
| /v1/keys | Admin | public_key (64 lowercase hex chars) | 201 key_id |
| /v1/keys/revoke | Admin | key_id | 200 ok |
| /v1/sessions | Admin | session_id, key_id | 201 authorized |
| /v1/sessions/close | Admin | session_id | 200 ok |
| /v1/challenges | Service | session_id, key_id | 201 challenge |
| /v1/verify | Service | session_id, key_id, envelope | 200 valid, reason |

An authorized backend must establish account/session ownership independently. The admin explicitly creates a unique opaque session ID bound to an enrolled key; closed sessions cannot be reused. Keys cannot be reactivated after revocation. Generate a new key for rotation. The service token authorizes all registered sessions, so this is a single trusted service boundary, not multi-tenant authorization.

Generate an Ed25519 client key locally, enroll only its raw public key hex through the administrator, authorize an opaque session, then request a challenge via the trusted service. Pass the returned challenge to `pulse.session_attestation.sign(private_key, challenge, claim)`. Submit the returned envelope together with the independently established session and key IDs to /v1/verify. A valid response is `{"valid":true,"reason":"ok"}`; a second submission of the same envelope returns valid false. Do not treat a 200 response alone as acceptance.

Errors use `{"error":"reason"}`: 400 invalid schema, 401 credential mismatch, 403 unauthorized context, 404 unknown route/key/session, 409 existing session/revoked key, 411 missing length, 413 oversized body, 415 non-JSON, 429 challenge capacity, 503 storage/unavailable. Invalid signature/expired/used challenges return 200 valid false. Never retry a consumed challenge; request a fresh one.

## Persistence and threat model

SQLite serializes write transactions with BEGIN IMMEDIATE. Enrollment, session authorization, revocation and pending challenges persist across restarts. Verification checks the exact stored challenge and signature and consumes the nonce in one transaction; a second worker using the same database cannot accept it twice. No raw behavioral features, signatures, or private keys are persisted. With v0.5, explicitly registered tournament players retain only the latest accepted label, server timestamp and receipt sequence in the same transaction; unregistered sessions do not retain behavioral claims. See [tournament dashboard](tournament-dashboard.md). Key/session metadata remains until operator-managed deletion; do not expose the database or restore old snapshots containing live challenges. Use a trustworthy synchronized server clock: expiration uses wall time across processes, and clock rollback or restoring an old database can undermine freshness. Database files and backups need restricted access.

Default TTL 30 seconds, at most four pending challenges per session and 4096 globally; stale entries are pruned on challenge issuance. Revocation and close delete pending challenges. No public key ownership check beyond the signed challenge; enrollment trust is the administrator's responsibility. Keys and sessions accumulate; define retention before deployment. A compromised client can sign fabricated scores. No hardware attestation, approved-policy enforcement, TLS, per-tenant access controls, or full request-rate limiting is included. The single-threaded loopback HTTP server has an idle socket timeout, not a total request deadline; use only in a trusted local environment. Before deployment, add a hardened TLS/auth gateway, identity-based session authorization, rate limits, durable backup/recovery and clock policy, policy allowlist, retention, monitoring, and independent security review.

## Tests

```bash
python -m unittest discover -s tests -p test_verification_api.py -v
```

Test cases cover persistence, concurrent connections, replay, tampering, expiry, binding, revocation, closed sessions, capacity, duplicate JSON and HTTP role separation.

## Scoped independent pilot credentials (v0.6)

The administrator can POST `/v1/pilot/credentials` with `session_id` and `key_id` to mint or rotate a two-hour session-scoped bearer token for an active authorized session. The pilot client uses this token on `/v1/pilot/challenges` and `/v1/pilot/verify`, with the same request fields and response schema as the service routes. Tokens are stored only as SHA-256 digests and checked inside the challenge/verification transaction. The global service/admin routes still require their respective credentials. Rotation invalidates outstanding challenges; closed or revoked sessions are denied. This is for a trusted single-PC loopback test only. See [independent pilot setup](independent-pilot.md).
