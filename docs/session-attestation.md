# Session attestation v0.3

Experimental local protocol. The existing standard-library HMAC prototype in pulse/attestation.py remains unchanged; new asymmetric consumers should use pulse.session_attestation for asymmetric signing. The verifier only holds public keys.

## Run the local demo

```bash
python -m pip install -r requirements-attestation.txt
python -m pulse.session_attestation
python -m unittest discover -s tests -p test_session_attestation.py -v
```

The demo generates an ephemeral software key, explicitly enrolls its public key, issues a challenge, signs an illustrative uncertain claim, and verifies the exact envelope twice. The first attempt succeeds; the second fails. The all-zero policy fingerprint in the demo is a placeholder, not a trained model identifier.

## Protocol

1. A trusted operator enrolls a raw 32-byte Ed25519 public key. Its ID is the lowercase SHA-256 hex digest of the raw key.
2. An authorized verifier caller issues a challenge for that key and an opaque session identifier. The challenge includes version 1, a 256-bit random nonce, and integer server timestamps. TTL defaults to 30 seconds, with a configured maximum of 120. The pending registry is bounded (4096 by default).
3. Client obtains a claim from behavioral_claim(scorer, window, threshold=0.5), which includes a label, experimental human-likeness score in integer basis points (or null for insufficient data), and SHA-256 of the model and scoring policy document. It does not include raw events, text or the input aggregate window. Then sign(private_key, challenge, claim) creates an envelope.
4. Verifier receives the envelope and independently trusted session/key context. It checks strict schema, enrollment, challenge equality, expiry using its monotonic clock, and signature. Under a process-local lock a successful challenge is consumed atomically; invalid signatures do not consume it. Revoking a key invalidates its pending challenges. Process restart discards pending state, so old envelopes fail.

Signed bytes are the ASCII domain prefix Pulse/session-attestation/v1 followed by a zero byte, then compact JSON of the challenge and claim with keys sorted lexicographically, ASCII escaping and no NaN. Version 1 uses only bounded ASCII strings, integers and null. Signature is lowercase hex of the 64-byte Ed25519 signature. Cross-language implementations must reproduce these exact bytes, not arbitrary JSON formatting.

## Example integration

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import Verifier, public_bytes, behavioral_claim, sign

# model and window are supplied by the current experimental behavior pipeline.
from pulse.model import HybridScorer
scorer = HybridScorer(model)
client_key = Ed25519PrivateKey.generate()
verifier = Verifier()
kid = verifier.enroll(public_bytes(client_key.public_key()))
challenge = verifier.issue(kid, "opaque-session")
claim = behavioral_claim(model, window)
envelope = sign(client_key, challenge, claim)
ok, reason = verifier.verify(envelope, session_id="opaque-session", expected_key_id=kid)
```

## Threat model and limits

- Valid means an enrolled private key signed this specific claim for a fresh verifier challenge, once within this process. It does not mean human present, sensor data fresh, classifier correct or AI absent. A compromised client can sign fabricated or previously captured claims. The server timestamps describe challenge issuance, not sensor capture.
- Software keys are exportable and not hardware-bound. The demo uses ephemeral keys; no durable storage, key recovery, rotation policy, or TPM integration is provided. Never persist unencrypted private keys to source control.
- Enrollment is a privileged local operation, not an authenticated network endpoint. The trusted caller must bind session/key to account context independently. Do not use context copied from an untrusted envelope.
- Pending challenges, trust registry and revocation are in memory only. Multi-worker verification requires shared atomic storage and persistent trust/revocation. No HTTP transport, TLS configuration, API authentication, rate limiting, or desktop live signing is added in this milestone. The helper can be called by a future trusted session pipeline.
- A policy fingerprint identifies bytes derived from the local model, novelty limit and threshold, not model quality or approval. An attacker can supply any digest. The human-likeness score is not a calibrated probability. Verify approved policy IDs and validate behavior separately before any policy decision.
- A key ID can correlate sessions. Use consent, scoped keys and opaque session IDs; limit retention. This is not a zero-knowledge proof. Signed envelopes and logs may be sensitive.
- Before production: independent security review, authenticated enrollment, secure key custody, challenge authorization and rate limiting, durable replay-safe storage, strict duplicate-key rejecting bounded JSON parsing, and real-world behavioral validation.

## Validation

The 13 new unit tests cover replay, expiry, concurrent duplicate submission, tampering, wrong context, wrong signer, revoked/unknown keys, challenge substitution, malformed claims, capacity, restart and minimized claims. The local demo is a functional cryptographic smoke test, not a live sensor test.
