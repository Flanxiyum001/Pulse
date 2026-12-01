# Session attestation (protocol v2)

Experimental Ed25519 protocol in `pulse.session_attestation`. The verifier only holds public keys.

**Changed in v2:** devices sign their input *window summary* instead of a self-computed label and score. In v1, a modified client could sign `human_like` with a perfect score and it would verify. Now the verifier scores the signed evidence itself (see [verification API](verification-api.md)). v1 envelopes are rejected as malformed.

## Run the local demo

```bash
python -m pip install -r requirements-attestation.txt
python -m pulse.session_attestation
python -m unittest discover -s tests -p test_session_attestation.py -v
```

The demo generates an ephemeral software key, explicitly enrolls its public key, issues a challenge, signs an empty illustrative window and verifies the exact envelope twice. The first attempt succeeds; the second fails.

## Protocol

1. A trusted operator enrolls a raw 32-byte Ed25519 public key. Its ID is the lowercase SHA-256 hex digest of the raw key.
2. An authorized verifier caller issues a challenge for that key and an opaque session identifier. The challenge includes version 2, a 256-bit random nonce, and integer server timestamps. TTL defaults to 30 seconds, with a configured maximum of 120. The pending registry is bounded (4096 by default).
3. The client signs with `sign(private_key, challenge, window)`, where `window` is one summary from the recorder: aggregate timing statistics with no raw events, key identities, text or positions. `sign` first normalizes it: non-finite numbers become null and floats are rounded to 6 decimal places. The envelope is `{"challenge", "window", "signature"}`. Window evidence is schema-checked: allowed top-level fields only, at most 3 levels deep, short ASCII lowercase keys, finite numbers, short ASCII strings, no booleans, at most 4096 bytes canonical.
4. Verifier receives the envelope and independently trusted session/key context. It checks strict schema, enrollment, challenge equality, expiry using its monotonic clock, and signature. Under a process-local lock a successful challenge is consumed atomically; invalid signatures do not consume it. Revoking a key invalidates its pending challenges. Process restart discards pending state, so old envelopes fail.

Signed bytes are the ASCII domain prefix Pulse/session-attestation/v2 followed by a zero byte, then compact JSON of `{"challenge", "window"}` with keys sorted lexicographically, ASCII escaping and no NaN. Floats use Python's shortest round-trip representation after rounding to 6 decimals; other-language clients must reproduce the exact bytes. Signature is lowercase hex of the 64-byte Ed25519 signature. Cross-language implementations must reproduce these exact bytes, not arbitrary JSON formatting.

## Example integration

```python
from pulse.sdk import DeviceKey
from pulse.session_attestation import Verifier, public_bytes

device = DeviceKey.generate()
verifier = Verifier()                                   # in-memory, single process
kid = verifier.enroll(bytes.fromhex(device.public_key_hex))
challenge = verifier.issue(kid, "opaque-session")
envelope = device.sign(challenge, window)               # window from LiveCapture/recorder
ok, reason = verifier.verify(envelope, session_id="opaque-session", expected_key_id=kid)
# For durable, multi-process use and server-side scoring, use pulse.verification_api.
```

## Threat model and limits

- Valid means an enrolled private key signed this specific window evidence for a fresh verifier challenge, once. It does not mean human present, sensor data genuine, classifier correct or AI absent. A compromised client can sign fabricated or previously captured windows; v2 only stops it from choosing its own score. The server timestamps describe challenge issuance, not sensor capture.
- Software keys are exportable and not hardware-bound. The demo uses ephemeral keys; no durable storage, key recovery, rotation policy, or TPM integration is provided. Never persist unencrypted private keys to source control.
- Enrollment is a privileged local operation, not an authenticated network endpoint. The trusted caller must bind session/key to account context independently. Do not use context copied from an untrusted envelope.
- Pending challenges, trust registry and revocation are in memory only. Multi-worker verification requires shared atomic storage and persistent trust/revocation. No HTTP transport, TLS configuration, API authentication, rate limiting, or desktop live signing is added in this milestone. The helper can be called by a future trusted session pipeline.
- The verifier's `policy_digest` identifies the exact model, novelty limit and threshold that scored a window. It identifies the policy, not its quality or approval.
- A key ID can correlate sessions. Use consent, scoped keys and opaque session IDs; limit retention. This is not a zero-knowledge proof. Window summaries are behavioral data: they reach the verifier, which must not log or store them.
- Before production: independent security review, authenticated enrollment, secure key custody, challenge authorization and rate limiting, durable replay-safe storage, strict duplicate-key rejecting bounded JSON parsing, and real-world behavioral validation.

## Validation

Unit tests cover replay, expiry, concurrent duplicate submission, tampering with the window, wrong context, wrong signer, revoked and unknown keys, challenge substitution, malformed and oversized windows, normalization, capacity, restart and rejection of v1 claim envelopes. The demo is a cryptographic smoke test, not a live sensor test.
