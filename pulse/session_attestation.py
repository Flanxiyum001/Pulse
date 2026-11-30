"""Experimental Ed25519 attestations. Authenticates a claim, not its truth."""
import hashlib
import json
import re
import secrets
import time
from threading import Lock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

DOMAIN = b"Pulse/session-attestation/v1\x00"
LABELS = ("human_like", "needs_review", "uncertain")
CHALLENGE = {"version", "key_id", "session_id", "nonce", "issued_at", "expires_at"}
CLAIM = {"label", "score_bps", "policy_sha256"}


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


def behavioral_claim(scorer, window, *, threshold=0.5):
    if type(threshold) not in (int, float) or not 0 <= threshold <= 1:
        raise ValueError("Invalid threshold")
    score = scorer(window)
    if score is not None and (type(score) not in (int, float) or not 0 <= score <= 1):
        raise ValueError("Invalid behavioral score")
    label = "uncertain" if score is None else "human_like" if score > threshold else "needs_review"
    return {"label": label, "score_bps": None if score is None else round(score * 10000),
            "policy_sha256": policy_digest(scorer, threshold)}


def _check_challenge(c):
    if (not isinstance(c, dict) or set(c) != CHALLENGE or
            type(c["version"]) is not int or c["version"] != 1 or
            not _hex(c["key_id"], 64) or not _hex(c["nonce"], 64) or not _session(c["session_id"]) or
            type(c["issued_at"]) is not int or type(c["expires_at"]) is not int or
            not 0 <= c["issued_at"] < c["expires_at"] <= 2**53-1 or
            c["expires_at"] - c["issued_at"] > 120):
        raise ValueError("Invalid challenge")


def _check_claim(c):
    if not isinstance(c, dict) or set(c) != CLAIM or c["label"] not in LABELS or not _hex(c["policy_sha256"], 64):
        raise ValueError("Invalid behavioral claim")
    score = c["score_bps"]
    if score is None:
        if c["label"] != "uncertain":
            raise ValueError("Missing behavioral score")
    elif type(score) is not int or not 0 <= score <= 10000:
        raise ValueError("Invalid behavioral score")


def _message(challenge, claim):
    _check_challenge(challenge)
    _check_claim(claim)
    return DOMAIN + json.dumps({"challenge": challenge, "claim": claim}, sort_keys=True,
                               separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sign(key, challenge, claim):
    """Sign a verifier challenge and a minimal, locally supplied claim."""
    challenge, claim = dict(challenge), dict(claim)
    message = _message(challenge, claim)
    if challenge["key_id"] != key_id(key.public_key()):
        raise ValueError("Challenge is not addressed to this key")
    return {"challenge": challenge, "claim": claim, "signature": key.sign(message).hex()}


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
            c = {"version": 1, "key_id": kid, "session_id": session_id, "nonce": nonce,
                 "issued_at": issued, "expires_at": issued + self._ttl}
            _check_challenge(c)
            self._pending[nonce] = (c.copy(), now + self._ttl)
            return c

    def verify(self, envelope, *, session_id, expected_key_id):
        """Return (ok, reason); require trusted caller's session/key context."""
        try:
            if not isinstance(envelope, dict) or set(envelope) != {"challenge", "claim", "signature"}:
                return False, "malformed"
            challenge, claim, signature = envelope["challenge"], envelope["claim"], envelope["signature"]
            message = _message(challenge, claim)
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
    claim = {"label": "uncertain", "score_bps": None, "policy_sha256": "0" * 64}
    envelope = sign(key, challenge, claim)
    for _ in range(2):
        print(verifier.verify(envelope, session_id="demo-session", expected_key_id=kid))


if __name__ == "__main__":
    demo()
