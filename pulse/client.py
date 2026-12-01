"""Supported Ed25519 participant SDK for Pulse's experimental v1 protocol."""
import http.client
import json
import re
import ssl
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import (
    _check_challenge, _check_claim, _session, behavioral_claim, key_id, sign,
)
from pulse.verification_api import Rejected, strict_json, token

MAX_RESPONSE = 8192


class SDKError(RuntimeError):
    """Transport/protocol failure, not evidence against a participant."""


class Client:
    """Fixed-origin client. No automatic retries, redirects, or capture."""

    def __init__(self, origin, session_id, key, credential, *,
                 allow_loopback_http=False, ca_file=None, timeout=5):
        if not isinstance(origin, str) or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?", origin):
            raise ValueError("Use an HTTP(S) origin without path, credentials or query")
        u = urlsplit(origin)
        if u.scheme != "https" and not (allow_loopback_http is True and u.hostname == "127.0.0.1"):
            raise ValueError("HTTPS required (explicit loopback HTTP for tests only)")
        if not u.hostname or not 1 <= (u.port if u.port is not None else 443 if u.scheme == "https" else 80) <= 65535:
            raise ValueError("Invalid origin")
        if not _session(session_id) or not token(credential) or not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Invalid session, credential or Ed25519 private key")
        if type(timeout) not in (int, float) or not 0 < timeout <= 30:
            raise ValueError("Timeout must be in (0, 30] seconds")
        self._origin, self._key, self._credential = u, key, credential
        self.session_id, self.key_id, self.timeout = session_id, key_id(key.public_key()), timeout
        self._tls = ssl.create_default_context(cafile=ca_file) if u.scheme == "https" else None

    def _post(self, path, body):
        if path not in ("/v1/pilot/challenges", "/v1/pilot/verify"):
            raise SDKError("Unsupported participant endpoint")
        u = self._origin
        conn = (http.client.HTTPSConnection(u.hostname, u.port, timeout=self.timeout, context=self._tls)
                if self._tls else http.client.HTTPConnection(u.hostname, u.port, timeout=self.timeout))
        try:
            conn.request("POST", path, json.dumps(body, allow_nan=False).encode("ascii"),
                         {"Content-Type":"application/json", "Authorization":"Bearer "+self._credential,
                          "Accept":"application/json", "Connection":"close"})
            response = conn.getresponse()
            if response.status != (201 if path.endswith("/challenges") else 200):
                raise SDKError(f"Verification endpoint returned HTTP {response.status}")
            if response.headers.get_content_type() != "application/json":
                raise SDKError("Unexpected response content type")
            raw = response.read(MAX_RESPONSE+1)
            if len(raw) > MAX_RESPONSE:
                raise SDKError("Response exceeds size limit")
            value = strict_json(raw)
            if not isinstance(value, dict):
                raise SDKError("Invalid response object")
            return value
        except (OSError, ValueError, http.client.HTTPException, Rejected):
            raise SDKError("Verification transport or response failed") from None
        finally:
            conn.close()

    def submit_claim(self, claim, *, consent=False):
        """Return authenticated server verdict, not proof of humanity."""
        if consent is not True:
            raise SDKError("Explicit consent required")
        _check_claim(claim)
        claim = dict(claim)
        ctx = {"session_id":self.session_id, "key_id":self.key_id}
        challenge = self._post("/v1/pilot/challenges", ctx)
        try:
            _check_challenge(challenge)
            if challenge["session_id"] != self.session_id or challenge["key_id"] != self.key_id:
                raise ValueError("Challenge context mismatch")
            envelope = sign(self._key, challenge, claim)
        except (ValueError, TypeError, KeyError):
            raise SDKError("Invalid or mismatched challenge") from None
        result = self._post("/v1/pilot/verify", dict(ctx, envelope=envelope))
        if (set(result) != {"valid","reason"} or type(result["valid"]) is not bool
                or not isinstance(result["reason"], str)
                or not re.fullmatch(r"[a-z_]{1,64}", result["reason"])
                or result["valid"] != (result["reason"] == "ok")):
            raise SDKError("Invalid verification response")
        return result

    def submit_window(self, window, scorer, *, consent=False, threshold=0.5):
        if consent is not True:
            raise SDKError("Explicit consent required")
        return self.submit_claim(behavioral_claim(scorer, window, threshold=threshold), consent=True)
