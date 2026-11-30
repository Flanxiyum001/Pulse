"""Ed25519 session attestations over input-window evidence (protocol v2).

The device signs a verifier challenge together with its *window summary*
(aggregate timing statistics: no key identities, text or positions). The
verifier checks the signature, then scores the summary itself, so a modified
client can't simply sign a good score. A valid signature still only shows
that an enrolled key signed this evidence for a fresh challenge, not that the
input was genuine.
"""
import hashlib
import json
import math
import re
import secrets
import time
from threading import Lock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

VERSION = 2
DOMAIN = b"Pulse/session-attestation/v2\x00"
CHALLENGE = {"version", "key_id", "session_id", "nonce", "issued_at", "expires_at"}
WINDOW_FIELDS = {"window_start_s", "window_s", "motion", "path", "keys",
                 "injected_count", "absolute_mouse_count", "regularity"}
WINDOW_REQUIRED = {"window_s", "motion", "keys", "injected_count"}
MAX_WINDOW_BYTES = 4096


def _hex(value, size):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % size, value) is not None


def _session(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value) is not None


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(key):
    return hashlib.sha256(public_bytes(key)).hexdigest()


def policy_digest(scorer, threshold):
    """Fingerprint the model and scoring policy, not a trust endorsement."""
    document = {"type": "pulse-hybrid-v1", "model": scorer.model.to_dict(),
                "novelty_limit": scorer.limit, "threshold": threshold}
    return hashlib.sha256(json.dumps(document, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("ascii")).hexdigest()


def normalize_window(window):
    """Canonical form for signing: non-finite numbers -> null, floats rounded
    to 6 decimal places (stable across languages), structure copied."""
    def norm(v):
        if isinstance(v, bool):
            raise ValueError("Booleans are not allowed in window evidence")
        if isinstance(v, float):
            return round(v, 6) if math.isfinite(v) else None
        if isinstance(v, dict):
            return {k: norm(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [norm(x) for x in v]
        return v
    if not isinstance(window, dict):
        raise ValueError("Invalid window evidence")
    return norm(window)


def _check_window(w):
    """Strict, bounded schema for window evidence."""
    def ok(v, depth):
        if v is None or (type(v) is int and abs(v) <= 2**53):
            return True
        if type(v) is float:
            return math.isfinite(v)
        if isinstance(v, str):
            return len(v) <= 64 and v.isascii()
        if isinstance(v, list):
            return depth < 3 and len(v) <= 16 and all(ok(x, depth + 1) for x in v)
        if isinstance(v, dict):
            return (depth < 3 and len(v) <= 32 and
                    all(isinstance(k, str) and re.fullmatch(r"[a-z_]{1,40}", k)
                        and ok(x, depth + 1) for k, x in v.items()))
        return False
    if (not isinstance(w, dict) or not WINDOW_REQUIRED <= set(w) <= WINDOW_FIELDS
            or not ok(w, 0) or not isinstance(w["motion"], dict)
            or not isinstance(w["keys"], dict)):
        raise ValueError("Invalid window evidence")
    if len(_canonical(w)) > MAX_WINDOW_BYTES:
        raise ValueError("Window evidence too large")


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _check_challenge(c):
    if (not isinstance(c, dict) or set(c) != CHALLENGE or
            type(c["version"]) is not int or c["version"] != VERSION or
            not _hex(c["key_id"], 64) or not _hex(c["nonce"], 64) or not _session(c["session_id"]) or
            type(c["issued_at"]) is not int or type(c["expires_at"]) is not int or
            not 0 <= c["issued_at"] < c["expires_at"] <= 2**53-1 or
            c["expires_at"] - c["issued_at"] > 120):
        raise ValueError("Invalid challenge")


def _message(challenge, window):
    _check_challenge(challenge)
    _check_window(window)
    return DOMAIN + _canonical({"challenge": challenge, "window": window})


def sign(key, challenge, window):
    """Sign a verifier challenge together with one window summary.

    Returns the envelope ``{"challenge", "window", "signature"}`` to send to
    the verifier. ``window`` is normalized first, so pass the raw summary.
    """
    challenge, window = dict(challenge), normalize_window(window)
    message = _message(challenge, window)
    if challenge["key_id"] != key_id(key.public_key()):
        raise ValueError("Challenge is not addressed to this key")
    return {"challenge": challenge, "window": window, "signature": key.sign(message).hex()}


class Verifier:
    """Single-process trust registry and atomic, bounded challenge consumption."""

    def __init__(self, ttl=30, limit=4096, clock=time.time, monotonic=time.monotonic):
        if type(ttl) is not int or not 1 <= ttl <= 120 or type(limit) is not int or limit < 1:
            raise ValueError("Invalid verifier configuration")
        self._ttl, self._limit = ttl, limit
        self._clock, self._monotonic = clock, monotonic
        self._keys, self._pending = {}, {}
        self._lock = Lock()

    def enroll(self, raw_public_key):
        """Trusted operator action only; callers must authenticate enrollment."""
        key = Ed25519PublicKey.from_public_bytes(raw_public_key)
        kid = key_id(key)
        with self._lock:
            self._keys[kid] = key
        return kid

    def revoke(self, kid):
        with self._lock:
            self._keys.pop(kid, None)
            self._pending = {n: p for n, p in self._pending.items() if p[0]["key_id"] != kid}

    def _expire(self, now):
        self._pending = {n: p for n, p in self._pending.items() if p[1] > now}

    def issue(self, kid, session_id):
        if not _hex(kid, 64) or not _session(session_id):
            raise ValueError("Invalid key or session")
        with self._lock:
            if kid not in self._keys:
                raise ValueError("Unknown key")
            now = self._monotonic()
            self._expire(now)
            if len(self._pending) >= self._limit:
                raise ValueError("Challenge capacity reached")
            nonce = secrets.token_hex(32)
            while nonce in self._pending:
                nonce = secrets.token_hex(32)
            issued = int(self._clock())
            c = {"version": VERSION, "key_id": kid, "session_id": session_id, "nonce": nonce,
                 "issued_at": issued, "expires_at": issued + self._ttl}
            _check_challenge(c)
            self._pending[nonce] = (c.copy(), now + self._ttl)
            return c

    def verify(self, envelope, *, session_id, expected_key_id):
        """Return (ok, reason); require trusted caller's session/key context."""
        try:
            if not isinstance(envelope, dict) or set(envelope) != {"challenge", "window", "signature"}:
                return False, "malformed"
            challenge, window, signature = envelope["challenge"], envelope["window"], envelope["signature"]
            message = _message(challenge, window)
            if not _hex(signature, 128):
                return False, "malformed"
            if challenge["session_id"] != session_id or challenge["key_id"] != expected_key_id:
                return False, "context_mismatch"
            nonce = challenge["nonce"]
            with self._lock:
                self._expire(self._monotonic())
                key = self._keys.get(expected_key_id)
                if key is None:
                    return False, "unknown_key"
                pending = self._pending.get(nonce)
                if pending is None:
                    return False, "unknown_expired_or_used_nonce"
                if pending[0] != challenge:
                    return False, "challenge_mismatch"
                try:
                    key.verify(bytes.fromhex(signature), message)
                except InvalidSignature:
                    return False, "bad_signature"
                if pending[1] <= self._monotonic():
                    self._pending.pop(nonce, None)
                    return False, "unknown_expired_or_used_nonce"
                del self._pending[nonce]
                return True, "ok"
        except (TypeError, ValueError, KeyError, OverflowError):
            return False, "malformed"


def demo():
    key = Ed25519PrivateKey.generate()
    verifier = Verifier()
    kid = verifier.enroll(public_bytes(key.public_key()))
    challenge = verifier.issue(kid, "demo-session")
    window = {"window_s": 5.0, "motion": {"event_count": 0}, "keys": {"keystroke_count": 0},
              "injected_count": 0}
    envelope = sign(key, challenge, window)
    for _ in range(2):
        print(verifier.verify(envelope, session_id="demo-session", expected_key_id=kid))


if __name__ == "__main__":
    demo()
