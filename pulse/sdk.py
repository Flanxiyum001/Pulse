"""Legacy HMAC client SDK (developer preview; retained for compatibility).

New integrations should use pulse.client.Client with the Ed25519 API.

Typical use inside a Windows app or game client:

    from pulse.sdk import LiveCapture, PulseClient

    client = PulseClient("https://pulse.example.com", device_id, device_key)
    with LiveCapture() as capture:          # user has consented in your UI
        while playing:
            window = capture.next_window()  # blocks ~5 s
            result = client.verify_window(window, session_id="match-123")
            # result["assessment"]["result"] is one of:
            #   consistent_with_live_input | needs_review |
            #   insufficient_input | not_scored | invalid_window

Show users clearly when capture is running. Treat "needs_review" as a
reason for a person to look, never as an automatic penalty.
"""
import json
import math
import time
import urllib.error
import urllib.request
from typing import Mapping

from pulse.attestation import create_attestation
from pulse.recorder import DEFAULT_WINDOW_S, RawInputSession, WindowAggregator


class PulseError(RuntimeError):
    """Raised when the Pulse server rejects a request or can't be reached."""


class LiveCapture:
    """Consent-gated Windows input capture that yields window summaries.

    Only start it after the user has agreed in your UI. ``session`` is
    injectable for tests.
    """

    def __init__(self, window_s: float = DEFAULT_WINDOW_S,
                 session: RawInputSession | None = None):
        if window_s <= 0:
            raise ValueError("window_s must be positive")
        self.window_s = window_s
        self._session = session or RawInputSession(
            WindowAggregator(clock=lambda: time.perf_counter_ns() / 1e6))

    def start(self) -> "LiveCapture":
        self._session.start()
        return self

    def stop(self) -> None:
        self._session.stop()
        self._session.agg.flush()

    @property
    def running(self) -> bool:
        return self._session.alive

    def next_window(self) -> dict:
        """Wait one window and return its summary (no keys, text or positions)."""
        time.sleep(self.window_s)
        if not self.running:
            raise PulseError("input capture stopped")
        return self._session.agg.flush()

    def __enter__(self) -> "LiveCapture":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


def _clean(value):
    """Replace non-finite floats so summaries serialize as strict JSON."""
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


class PulseClient:
    """Talks to a Pulse verification server on behalf of one enrolled device."""

    def __init__(self, base_url: str, device_id: str, key_hex: str,
                 timeout_s: float = 10.0):
        if not base_url.startswith(("https://", "http://127.0.0.1",
                                    "http://localhost")):
            raise ValueError("use https:// (plain http only for localhost)")
        self.base_url = base_url.rstrip("/")
        self.device_id = device_id
        self._key = bytes.fromhex(key_hex)
        self.timeout_s = timeout_s

    def _post(self, path: str, body: Mapping) -> dict:
        req = urllib.request.Request(
            self.base_url + path, method="POST",
            data=json.dumps(body, allow_nan=False).encode(),
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read()).get("error", "")
            except (ValueError, AttributeError):
                detail = ""
            raise PulseError(f"server returned {exc.code}: {detail}") from None
        except (urllib.error.URLError, TimeoutError) as exc:
            raise PulseError(f"could not reach Pulse server: {exc}") from None

    def verify_window(self, summary: Mapping, session_id: str) -> dict:
        """Get a nonce, sign the window summary and have the server assess it."""
        nonce = self._post("/v1/nonce", {"session_id": session_id})["nonce"]
        attestation = create_attestation(self.device_id, self._key, session_id,
                                         _clean(dict(summary)), nonce)
        return self._post("/v1/verify", attestation)
