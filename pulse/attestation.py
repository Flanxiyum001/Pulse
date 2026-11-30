"""Signed, fresh, single-use session attestations (research prototype).

Uses stdlib HMAC-SHA256 with a per-device secret so it runs with no
dependencies. Production should use a hardware-backed asymmetric key
(TPM / Secure Enclave, Ed25519 or P-256) so the verifier never holds the
signing secret.

A valid attestation shows *which enrolled device produced this summary,
recently, once*. It does NOT prove the summary came from real sensors: a
compromised client can sign anything.
"""
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Callable, Mapping

VERSION = 1
DEFAULT_TTL_S = 30.0


def _canonical(payload: Mapping[str, object]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def create_attestation(device_id: str, key: bytes, session_id: str,
                       features: Mapping[str, object], server_nonce: str,
                       now: float | None = None) -> dict[str, object]:
    """Sign a window's feature summary, bound to a server-issued nonce."""
    payload = {
        "v": VERSION,
        "device_id": device_id,
        "session_id": session_id,
        "nonce": server_nonce,
        "issued_at": time.time() if now is None else now,
        "features": dict(features),
    }
    sig = hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()
    return {"payload": payload, "sig": sig}


class Verifier:
    """Issues nonces and verifies attestations exactly once each."""

    def __init__(self, device_keys: Mapping[str, bytes] | None = None,
                 ttl_s: float = DEFAULT_TTL_S,
                 clock: Callable[[], float] = time.time,
                 max_pending: int = 10_000):
        self._keys = dict(device_keys or {})
        self._ttl = ttl_s
        self._clock = clock
        self._max_pending = max_pending
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[str, float]] = {}  # nonce -> (session, expiry)

    def enroll(self, device_id: str, key: bytes) -> None:
        if len(key) < 16:
            raise ValueError("device key must be at least 16 bytes")
        with self._lock:
            self._keys[device_id] = bytes(key)

    def revoke(self, device_id: str) -> bool:
        with self._lock:
            return self._keys.pop(device_id, None) is not None

    def issue_nonce(self, session_id: str) -> str:
        with self._lock:
            self._expire()
            while len(self._pending) >= self._max_pending:  # drop oldest
                self._pending.pop(next(iter(self._pending)))
            nonce = secrets.token_urlsafe(16)
            self._pending[nonce] = (session_id, self._clock() + self._ttl)
            return nonce

    def verify(self, attestation: Mapping[str, object]) -> tuple[bool, str]:
        """Return (ok, reason). A nonce is consumed once the signature checks out."""
        with self._lock:
            return self._verify(attestation)

    def _verify(self, attestation: Mapping[str, object]) -> tuple[bool, str]:
        self._expire()
        try:
            payload = attestation["payload"]
            sig = attestation["sig"]
            device_id = payload["device_id"]
            nonce = payload["nonce"]
            session_id = payload["session_id"]
            issued_at = float(payload["issued_at"])
        except (KeyError, TypeError, ValueError):
            return False, "malformed"
        if payload.get("v") != VERSION:
            return False, "unsupported_version"
        key = self._keys.get(device_id)
        if key is None:
            return False, "unknown_device"
        expected = hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()
        if not isinstance(sig, str) or not hmac.compare_digest(expected, sig):
            return False, "bad_signature"
        pending = self._pending.pop(nonce, None)
        if pending is None:
            return False, "unknown_or_used_nonce"
        if pending[0] != session_id:
            return False, "session_mismatch"
        now = self._clock()
        if issued_at > now + 2 or now - issued_at > self._ttl:
            return False, "stale"
        return True, "ok"

    def _expire(self) -> None:
        now = self._clock()
        for n in [n for n, (_, exp) in self._pending.items() if exp < now]:
            del self._pending[n]
