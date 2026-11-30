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
import urllib.error
import urllib.request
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
        return cls(serialization.load_pem_private_key(
            Path(path).read_bytes(), password=password.encode()))

    def save(self, path, password):
        """Write the private key encrypted with ``password`` (owner-only file)."""
        from cryptography.hazmat.primitives import serialization
        if len(password) < 12:
            raise ValueError("use a password of at least 12 characters")
        data = self._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode()))
        path = Path(path)
        path.touch(mode=0o600, exist_ok=False)
        path.write_bytes(data)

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

    def __init__(self, base_url, token, timeout_s=10.0):
        if not base_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError("use https:// (plain http only for localhost)")
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout_s = timeout_s

    def _post(self, path, body):
        req = urllib.request.Request(
            self.base_url + path, method="POST",
            data=json.dumps(body, allow_nan=False).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + self._token})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            try:
                reason = json.loads(exc.read()).get("error")
            except (ValueError, AttributeError):
                reason = None
            raise PulseError(f"server returned {exc.code}: {reason}",
                             exc.code, reason) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise PulseError(f"could not reach Pulse server: {exc}") from None

    # Admin token
    def enroll_key(self, public_key_hex):
        return self._post("/v1/keys", {"public_key": public_key_hex})["key_id"]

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
