"""Pulse verification server (developer preview).

A small JSON-over-HTTP service, standard library only:

    GET    /v1/health                   -> {"status", "version", "model_loaded"}
    POST   /v1/devices         (admin)  -> {"device_id", "key"}   enroll a device
    DELETE /v1/devices/<id>    (admin)  -> {"revoked": bool}
    POST   /v1/nonce   {"session_id"}   -> {"nonce", "expires_in_s"}
    POST   /v1/verify  {attestation}    -> {"valid", "reason", "assessment"}

The device signs its *window summary*. The server checks the signature,
freshness and single use, then scores the summary itself, so a modified
client can't just report a good score. The assessment is evidence for
review, never a verdict that someone is or isn't human.

Run behind a TLS-terminating reverse proxy; this server speaks plain HTTP.

    PULSE_ADMIN_TOKEN=... python -m pulse.server --model model.json
"""
import argparse
import hmac
import json
import os
import re
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Mapping

from pulse import __version__
from pulse.attestation import DEFAULT_TTL_S, Verifier

MAX_BODY = 64 * 1024
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def assess(summary: Mapping, scorer: Callable | None, threshold: float) -> dict:
    """Turn a scorer's output into the public assessment object."""
    if scorer is None:
        return {"score": None, "result": "not_scored"}
    try:
        score = scorer(summary)
    except (ValueError, KeyError, TypeError, OverflowError):
        return {"score": None, "result": "invalid_window"}
    if score is None:
        return {"score": None, "result": "insufficient_input"}
    return {"score": round(score, 4), "threshold": threshold,
            "result": ("consistent_with_live_input" if score > threshold
                       else "needs_review")}


class PulseService:
    """Transport-independent logic behind the HTTP endpoints."""

    def __init__(self, admin_token: str, scorer: Callable | None = None,
                 threshold: float = 0.5, devices_path: str | Path | None = None,
                 verifier: Verifier | None = None):
        if len(admin_token) < 16:
            raise ValueError("admin token must be at least 16 characters")
        self.admin_token = admin_token
        self.scorer = scorer
        self.threshold = threshold
        self.verifier = verifier or Verifier()
        self.devices_path = Path(devices_path) if devices_path else None
        self._devices: dict[str, str] = {}
        if self.devices_path and self.devices_path.exists():
            for device_id, key_hex in json.loads(
                    self.devices_path.read_text(encoding="utf-8")).items():
                self._add_device(device_id, key_hex)

    def _add_device(self, device_id: str, key_hex: str) -> None:
        self.verifier.enroll(device_id, bytes.fromhex(key_hex))
        self._devices[device_id] = key_hex

    def _save(self) -> None:
        if not self.devices_path:
            return
        tmp = self.devices_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._devices), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.devices_path)

    def is_admin(self, authorization: str | None) -> bool:
        expected = f"Bearer {self.admin_token}"
        return authorization is not None and hmac.compare_digest(
            authorization.encode(), expected.encode())

    def health(self) -> dict:
        return {"status": "ok", "version": __version__,
                "model_loaded": self.scorer is not None}

    def enroll(self, device_id: str | None = None) -> dict:
        device_id = device_id or "dev_" + secrets.token_hex(8)
        if not ID_RE.match(device_id):
            raise ValueError("device_id must be 1-64 letters, digits, - or _")
        if device_id in self._devices:
            raise ValueError("device already enrolled")
        key_hex = secrets.token_hex(32)
        self._add_device(device_id, key_hex)
        self._save()
        return {"device_id": device_id, "key": key_hex}

    def revoke(self, device_id: str) -> dict:
        removed = self.verifier.revoke(device_id)
        self._devices.pop(device_id, None)
        self._save()
        return {"revoked": removed}

    def nonce(self, session_id: str) -> dict:
        if not isinstance(session_id, str) or not ID_RE.match(session_id):
            raise ValueError("session_id must be 1-64 letters, digits, - or _")
        return {"nonce": self.verifier.issue_nonce(session_id),
                "expires_in_s": DEFAULT_TTL_S}

    def verify(self, attestation: Mapping) -> dict:
        ok, reason = self.verifier.verify(attestation)
        assessment = None
        if ok:
            features = attestation["payload"].get("features")
            assessment = assess(features if isinstance(features, dict) else {},
                                self.scorer, self.threshold)
        return {"valid": ok, "reason": reason, "assessment": assessment}


def make_handler(service: PulseService):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Pulse/" + __version__

        def log_message(self, fmt, *args):  # no request logging by default
            pass

        def _send(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ValueError("request body too large")
            raw = self.rfile.read(length) if length else b"{}"
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("expected a JSON object")
            return data

        def _admin(self) -> bool:
            if service.is_admin(self.headers.get("Authorization")):
                return True
            self._send(401, {"error": "admin token required"})
            return False

        def _route(self, method: str) -> None:
            try:
                if method == "GET" and self.path == "/v1/health":
                    return self._send(200, service.health())
                if method == "POST" and self.path == "/v1/devices":
                    if self._admin():
                        self._send(201, service.enroll(self._body().get("device_id")))
                    return
                if method == "DELETE" and self.path.startswith("/v1/devices/"):
                    if self._admin():
                        self._send(200, service.revoke(self.path.rsplit("/", 1)[1]))
                    return
                if method == "POST" and self.path == "/v1/nonce":
                    return self._send(200, service.nonce(self._body().get("session_id")))
                if method == "POST" and self.path == "/v1/verify":
                    return self._send(200, service.verify(self._body()))
                self._send(404, {"error": "not found"})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send(400, {"error": str(exc)})

        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

        def do_DELETE(self):
            self._route("DELETE")

    return Handler


def make_server(service: PulseService, host: str = "127.0.0.1",
                port: int = 8787) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(service))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Pulse verification server (preview)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--model", help="model.json from `pulse.model train`")
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--devices", default="private/devices.json",
                   help="where enrolled device keys are kept (keep secret)")
    args = p.parse_args(argv)
    token = os.environ.get("PULSE_ADMIN_TOKEN", "")
    scorer = None
    if args.model:
        from pulse.model import HybridScorer, load
        scorer = HybridScorer(load(args.model))
    try:
        Path(args.devices).parent.mkdir(parents=True, exist_ok=True)
        service = PulseService(token, scorer, args.threshold, args.devices)
    except ValueError as exc:
        print(f"error: {exc} (set PULSE_ADMIN_TOKEN)", file=sys.stderr)
        return 2
    server = make_server(service, args.host, args.port)
    print(f"Pulse {__version__} listening on http://{args.host}:{args.port} "
          f"(model {'loaded' if scorer else 'not loaded'})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
