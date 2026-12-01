"""Pulse SDK (developer preview).

Three pieces, matching where each runs:

* ``LiveCapture`` (player's Windows PC): consent-gated input capture that
  yields 5-second window summaries. Standard library only.
* ``DeviceKey`` (player's PC): an Ed25519 key that signs a server challenge
  together with one window summary. The private key never leaves the device.
* ``PulseAPI`` (your backend): calls the verification API with the admin or
  service token. Never ship either token inside a desktop app.

Flow for one window:

    backend:  challenge = api.challenge(session_id, key_id)   # send to device
    device:   envelope  = device_key.sign(challenge, capture.next_window())
    backend:  result    = api.verify(session_id, key_id, envelope)
              result["assessment"]["result"] in {"consistent_with_live_input",
                  "needs_review", "insufficient_input", "not_scored", "invalid_window"}

Treat "needs_review" as a reason for a person to look, never an automatic
penalty. Signing needs the ``cryptography`` package; capture does not.
"""
import json
import time
import http.client
import re
import ssl
from urllib.parse import urlsplit
from pathlib import Path

from pulse.recorder import DEFAULT_WINDOW_S, RawInputSession, WindowAggregator


class PulseError(RuntimeError):
    """A request was rejected, the server was unreachable, or capture stopped."""

    def __init__(self, message, status=None, reason=None):
        super().__init__(message)
        self.status, self.reason = status, reason


class LiveCapture:
    """Consent-gated Windows input capture that yields window summaries.

    Only start it after the user has agreed in your UI, and show that it is
    running. ``session`` is injectable for tests.
    """

    def __init__(self, window_s=DEFAULT_WINDOW_S, session=None):
        if window_s <= 0:
            raise ValueError("window_s must be positive")
        self.window_s = window_s
        self._session = session or RawInputSession(
            WindowAggregator(clock=lambda: time.perf_counter_ns() / 1e6))

    def start(self):
        self._session.start()
        return self

    def stop(self):
        self._session.stop()
        self._session.agg.flush()

    @property
    def running(self):
        return self._session.alive

    def next_window(self):
        """Wait one window and return its summary (no keys, text or positions)."""
        time.sleep(self.window_s)
        if not self.running:
            raise PulseError("input capture stopped")
        return self._session.agg.flush()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()


class DeviceKey:
    """Ed25519 device key. Software keys are exportable; prefer OS-protected
    storage and plan for hardware-backed (TPM) keys before production."""

    def __init__(self, private_key):
        self._key = private_key

    @classmethod
    def generate(cls):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def load(cls, path, password):
        """Load a key saved with ``save`` (PEM, encrypted with ``password``)."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=password.encode())
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Expected Ed25519 key")
        return cls(key)

    def save(self, path, password):
        """Write the private key encrypted with ``password`` (owner-only file)."""
        from cryptography.hazmat.primitives import serialization
        if len(password) < 12:
            raise ValueError("use a password of at least 12 characters")
        data = self._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode()))
        path = Path(path)
        import os
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as file:
            file.write(data)

    @property
    def public_key_hex(self):
        from pulse.session_attestation import public_bytes
        return public_bytes(self._key.public_key()).hex()

    @property
    def key_id(self):
        from pulse.session_attestation import key_id
        return key_id(self._key.public_key())

    def sign(self, challenge, window):
        """Sign a server challenge together with one window summary."""
        from pulse.session_attestation import sign
        return sign(self._key, challenge, window)


class PulseAPI:
    """Backend client for the verification API (``pulse.verification_api``)."""

    def __init__(self, base_url, token, timeout_s=10.0, *, ca_file=None):
        if not isinstance(base_url, str) or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?", base_url):
            raise ValueError("Use an HTTP(S) origin without path, user info or query")
        origin = urlsplit(base_url)
        if origin.scheme != "https" and origin.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("HTTPS required for remote connections")
        if origin.port == 0 or not origin.hostname:
            raise ValueError("Invalid origin")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", token):
            raise ValueError("Invalid credential")
        if type(timeout_s) not in (int,float) or not 0 < timeout_s <= 30:
            raise ValueError("Invalid timeout")
        self.base_url = base_url.rstrip("/")
        self._origin, self._token, self.timeout_s = origin, token, timeout_s
        self._tls = ssl.create_default_context(cafile=ca_file) if origin.scheme == "https" else None

    def _post(self, path, body):
        from pulse.verification_api import strict_json, Rejected, ADMIN, SERVICE, PARTICIPANT
        if path not in ADMIN and path not in SERVICE and path not in PARTICIPANT:
            raise ValueError("Unsupported endpoint")
        u = self._origin
        conn = (http.client.HTTPSConnection(u.hostname, u.port, timeout=self.timeout_s, context=self._tls)
                if self._tls else http.client.HTTPConnection(u.hostname, u.port, timeout=self.timeout_s))
        try:
            conn.request("POST", path, json.dumps(body, allow_nan=False).encode("ascii"),
                         {"Content-Type":"application/json","Authorization":"Bearer "+self._token})
            response = conn.getresponse()
            raw = response.read(16385)
            if len(raw) > 16384 or response.headers.get_content_type() != "application/json":
                raise PulseError("Unexpected response", response.status)
            data = strict_json(raw)
            if not isinstance(data, dict):
                raise PulseError("Invalid response", response.status)
            if response.status not in (200,201):
                reason = data.get("error")
                reason = reason if isinstance(reason,str) and re.fullmatch(r"[a-z_]{1,64}",reason) else None
                raise PulseError("Verification request rejected",response.status,reason)
            return data
        except (OSError, ValueError, http.client.HTTPException, Rejected):
            raise PulseError("Verification transport or response failed") from None
        finally:
            conn.close()

    def mint_participant(self, session_id, key_id):
        return self._post("/v1/participant/token", {"session_id":session_id,"key_id":key_id})

    # Admin token
    def enroll_key(self, public_key_hex):
        return self._post("/v1/keys", {"public_key": public_key_hex})["key_id"]

    def enroll_p256(self, public_key_hex):
        """Enroll a P-256 key; this does not establish hardware provenance."""
        return self._post("/v1/keys/p256", {"public_key": public_key_hex})["key_id"]

    def revoke_key(self, key_id):
        self._post("/v1/keys/revoke", {"key_id": key_id})

    def authorize_session(self, session_id, key_id):
        self._post("/v1/sessions", {"session_id": session_id, "key_id": key_id})

    def close_session(self, session_id):
        self._post("/v1/sessions/close", {"session_id": session_id})

    # Service token
    def challenge(self, session_id, key_id):
        return self._post("/v1/challenges", {"session_id": session_id, "key_id": key_id})

    def verify(self, session_id, key_id, envelope):
        """Returns {"valid", "reason", "assessment"}; assessment is null if invalid."""
        return self._post("/v1/verify", {"session_id": session_id, "key_id": key_id,
                                         "envelope": envelope})

class ParticipantClient:
    """Session-scoped v2 client; sends aggregate windows, never starts capture."""
    def __init__(self, origin, session_id, device, credential, *, ca_file=None,
                 allow_loopback_http=False):
        from pulse.session_attestation import _session
        if not _session(session_id):
            raise ValueError("Invalid session")
        if not origin.startswith("https://") and allow_loopback_http is not True:
            raise ValueError("Explicit local HTTP opt-in required")
        self.api = PulseAPI(origin, credential, ca_file=ca_file)
        self.session_id, self.device = session_id, device

    def submit(self, window, *, consent=False, authority_callback=None):
        from pulse.session_attestation import _check_challenge
        if consent is not True:
            raise PulseError("Explicit consent required")
        ctx = {"session_id":self.session_id, "key_id":self.device.key_id}
        challenge = self.api._post("/v1/participant/challenges", ctx)
        try:
            _check_challenge(challenge)
            if challenge["session_id"] != self.session_id or challenge["key_id"] != self.device.key_id:
                raise ValueError("Challenge context mismatch")
            envelope = self.device.sign(challenge,window)
        except (ValueError,TypeError,KeyError):
            raise PulseError("Invalid challenge or evidence") from None
        body = dict(ctx,envelope=envelope)
        path = "/v1/participant/verify"
        if authority_callback is not None:
            body["assertion"] = authority_callback(challenge.copy())
            path = "/v1/participant/attested-verify"
        result = self.api._post(path,body)
        if (set(result) != {"valid","reason","assessment"} or type(result["valid"]) is not bool
                or not isinstance(result["reason"],str) or result["valid"] != (result["reason"] == "ok")
                or (result["valid"] and not isinstance(result["assessment"],dict))
                or (not result["valid"] and result["assessment"] is not None)):
            raise PulseError("Invalid verification response")
        return result
