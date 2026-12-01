# Hardened deployment staging (v0.7)

This is a single-host, localhost-published TLS staging template, not a production service or an invitation to expose it publicly. It serves the Ed25519 verification path only. No cloud account, DNS, remote server or real participants are configured.

## Architecture

Nginx terminates TLS and exposes only POST /v1/pilot/challenges and /v1/pilot/verify. Its published port is bound to 127.0.0.1:8443. The Gunicorn WSGI API runs as non-root UID 10001 in a private Docker network, has no host-published port, and uses a persistent SQLite volume. The admin/service routes are reachable only inside the private network; do not attach untrusted containers to it. The legacy HMAC service and organizer GUI are not deployed by this template. Do not run the permissive local API against the same database while the hardened gateway is running: that would bypass the allowlist.

The gateway checks role credentials, content type, bounded body length and strict JSON. Approved policy digests are mandatory at startup; unapproved claims are rejected after signature verification but before receipt update/nonce consumption. This checks only an asserted digest, not actual execution of the approved model. A compromised client can still sign fabricated claims.

Nginx applies per-source-IP request rate (2 requests/s, burst 6), connection limit (4), header/body size limits and idle timeouts. Gunicorn has bounded workers and request header sizes. IP limits are not identity-based quotas and shared networks may be throttled together; they do not stop distributed denial of service. No access logs are enabled. Use infrastructure health monitoring without collecting tokens or participant claims.

## Local staging setup (Linux Docker host)

Install Docker Engine with Compose v2, Python and OpenSSL. From repository root:

```bash
mkdir -p deploy/secrets deploy/tls
python -c 'import secrets; print(secrets.token_urlsafe(32))' > deploy/secrets/admin.txt
python -c 'import secrets; print(secrets.token_urlsafe(32))' > deploy/secrets/service.txt
sudo chown 10001:10001 deploy/secrets/*.txt
sudo chmod 0400 deploy/secrets/*.txt
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 -keyout deploy/tls/key.pem -out deploy/tls/cert.pem
chmod 0600 deploy/tls/key.pem
```

The certificate is for local staging only; never disable TLS verification. The non-root API UID must be able to read the mounted secret files (rootless Docker/Windows mappings differ; adapt ownership securely). Keep secret directories private. For real deployments use managed certificate issuance and secrets management. Do not commit these files.

Set PULSE_APPROVED_POLICIES to a comma-separated list of explicitly reviewed policy digests computed with pulse.session_attestation.policy_digest(scorer, threshold). The hardened gateway refuses empty lists, all-zero and no-model placeholders. For synthetic disposable CI only, the digest is 64 lowercase 'a' characters; never use that as a real policy.

```bash
export PULSE_APPROVED_POLICIES=REPLACE_WITH_REVIEWED_DIGEST
docker compose -f deploy/compose.yml config --quiet
docker compose -f deploy/compose.yml up -d --build --wait
curl --cacert deploy/tls/cert.pem https://127.0.0.1:8443/
```

The last request should return HTTP 404, because only the two pilot routes are exposed. The internal health check is not externally exposed. Use the existing provisioning helper inside the API container with the admin secret file (never pass secrets as command-line arguments); see deploy/smoke.py for a disposable example. The existing Windows pilot CLI remains loopback HTTP-only; it is not yet a remote TLS client. The staged TLS API can be exercised by the included synthetic smoke check, not actual Windows participants.

## Validation

```bash
python -m unittest discover -s tests -p test_gateway.py -v
```

The deployment CI job generates disposable credentials and a certificate, builds containers, validates TLS route isolation, tests signed policy acceptance, replay rejection and throttling, then tears down the disposable volume. Run deploy/smoke.py only against fresh disposable staging state with the CI-only policy, never a real participant database. The script uses the same fixed local port as the template.

## Operations and remaining gates

- Software keys are still exportable. Hardware-backed keys and trusted capture are not implemented. Policy digests are not attestation of model execution.
- Single host SQLite with serialized writes. Do not mount on shared network storage or run multiple hosts against independent copies. For multi-host deployments design a shared transactional datastore, replay-safe recovery and tenant isolation first.
- Protect state volume, credentials and certificates. Define retention and deletion. Close/revoke/withdraw removes scoped credentials; closed session and key metadata persist. On backup restore, invalidate pending challenges and rotate scoped tokens before serving requests; use synchronized trusted clocks. Test backup/restore and failure recovery before deployment.
- Rotate global tokens and certificates by securely replacing files and recreating containers. Proxy may need restarting after backend address changes. Image tags and dependencies are not immutable digests; pin and scan release artifacts, run dependency review, load tests and independent security testing before launch.
- This template does not implement public ingress, cloud provisioning, multi-tenant identity/authorization, a remote desktop client, per-account quotas, or production monitoring. Do not change the published bind address until the launch gates are met. No automated enforcement.
- To stop staging while keeping data: docker compose -f deploy/compose.yml down. To delete **disposable** state only: append --volumes. Never remove a participant database without following the agreed retention/withdrawal policy.
