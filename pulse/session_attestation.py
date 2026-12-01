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
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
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
    if isinstance(key, ec.EllipticCurvePublicKey):
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("Expected P-256")
        return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(key):
    raw = public_bytes(key)
    # Preserve existing Ed25519 identifiers; domain-separate P-256.
    return hashlib.sha256(b"Pulse/key/p256/v1\x00" + raw if len(raw) == 65 else raw).hexdigest()


def parse_public(raw):
    if len(raw) == 32:
        return Ed25519PublicKey.from_public_bytes(raw)
    if len(raw) == 65 and raw[0] == 4:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    raise ValueError("Unsupported public key encoding")


def verify_signature(key, signature, message):
    if len(signature) != 64:
        raise InvalidSignature()
    if isinstance(key, ec.EllipticCurvePublicKey):
        r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        key.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
    else:
        key.verify(signature, message)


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
    """Allowlisted aggregate fields only; bounds are engineering safeguards."""
    def number(v, low=0, high=1e9):
        return type(v) in (int, float) and low <= v <= high and math.isfinite(v)
    def count(v):
        return type(v) is int and 0 <= v <= 1_000_000
    def group(v, counts, stats, required):
        if not isinstance(v, dict) or not required <= set(v) <= counts | set(stats):
            return False
        return all(count(x) if k in counts else x is None or number(x, *stats[k])
                   for k,x in v.items())
    motion_counts = {"event_count", "zero_interval_count"}
    motion_stats = {k:(0,1e9) for k in ("duration_ms","interval_mean_ms","interval_std_ms","motion_mean","motion_std")}
    key_counts = {"keystroke_count","rollover_count","unpaired_count"}
    key_stats = {k:(0,1e9) for k in ("dwell_mean_ms","dwell_std_ms","flight_mean_ms","flight_std_ms")}
    path_stats = {"velocity_autocorr":(-1,1), "turn_angle_mean":(0,3.141593),
                  "peak_position_mean":(0,1), "end_speed_ratio":(0,1),
                  "submovements_per_stroke":(0,1e6)}
    if (not isinstance(w, dict) or not WINDOW_REQUIRED <= set(w) <= WINDOW_FIELDS
            or not number(w["window_s"], 0, 3600) or w["window_s"] == 0
            or not count(w["injected_count"])
            or not group(w["motion"], motion_counts, motion_stats, {"event_count"})
            or not group(w["keys"], key_counts, key_stats, {"keystroke_count"})):
        raise ValueError("Invalid window evidence")
    if "window_start_s" in w and not number(w["window_start_s"]):
        raise ValueError("Invalid window start")
    if "absolute_mouse_count" in w and not count(w["absolute_mouse_count"]):
        raise ValueError("Invalid absolute count")
    if "path" in w and not group(w["path"], {"stroke_count"}, path_stats, set()):
        raise ValueError("Invalid path evidence")
    if "regularity" in w:
        r = w["regularity"]
        reasons = {"motion_intervals_near_constant","motion_step_near_constant",
                   "dwell_near_constant","flight_near_constant"}
        if (not isinstance(r, dict) or not {"status","reasons"} <= set(r) <= {"status","reasons","signals_checked"}
                or r["status"] not in ("insufficient_data","regular","no_flags")
                or not isinstance(r["reasons"],list) or len(r["reasons"]) > 4
                or not all(isinstance(x,str) and x in reasons for x in r["reasons"])
                or ("signals_checked" in r and (not count(r["signals_checked"]) or r["signals_checked"] > 2))):
            raise ValueError("Invalid regularity evidence")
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
        key = parse_public(raw_public_key)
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
                    verify_signature(key, bytes.fromhex(signature), message)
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
