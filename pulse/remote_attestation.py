"""Relying-party validation of external TPM attestation authority assertions.

No TPM quote parser or issuer is provided. The pinned authority must establish
hardware key provenance independently before issuing a challenge-bound result.
"""
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pulse.session_attestation import _canonical, _check_challenge, _hex, _session

DOMAIN = b"Pulse/authority-result/v1\x00"
FIELDS = {"version", "audience", "challenge_sha256", "key_id", "issued_at",
          "expires_at", "result"}


class AttestationAuthority:
    def __init__(self, public_key_hex, audience):
        if not _hex(public_key_hex,64) or not _session(audience):
            raise ValueError("Invalid pinned authority or audience")
        self.key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        self.audience = audience

    def verify(self, assertion, challenge, now):
        """Verify a short-lived authority result bound to exactly one challenge."""
        try:
            _check_challenge(challenge)
            if not isinstance(assertion,dict) or set(assertion) != {"claims","signature"}:
                return False
            c,sig = assertion["claims"],assertion["signature"]
            if (not isinstance(c,dict) or set(c) != FIELDS or
                type(c["version"]) is not int or c["version"] != 1 or
                c["audience"] != self.audience or c["result"] != "tpm_key_verified" or
                c["key_id"] != challenge["key_id"] or
                c["challenge_sha256"] != hashlib.sha256(_canonical(challenge)).hexdigest() or
                not _hex(sig,128) or type(c["issued_at"]) is not int or
                type(c["expires_at"]) is not int or type(now) is not int or
                not challenge["issued_at"] <= c["issued_at"] <= now < c["expires_at"] <= challenge["expires_at"]):
                return False
            self.key.verify(bytes.fromhex(sig),DOMAIN+_canonical(c))
            return True
        except (InvalidSignature,ValueError,TypeError,KeyError,OverflowError,RecursionError):
            return False
