"""Hardened WSGI adapter for the experimental Ed25519 API.

Use behind a trusted TLS reverse proxy; never publish the backend port.
"""
import hmac
import json
import os
import re
import sqlite3

from pulse.verification_api import (
    ADMIN, SERVICE, PILOT, MAX_BODY, Store, Rejected, dispatch, require,
    strict_json, token,
)

STATUS = {200:"OK", 201:"Created", 400:"Bad Request", 401:"Unauthorized",
          403:"Forbidden", 404:"Not Found", 405:"Method Not Allowed",
          409:"Conflict", 411:"Length Required", 413:"Content Too Large",
          415:"Unsupported Media Type", 429:"Too Many Requests",
          503:"Service Unavailable"}


class Gateway:
    def __init__(self, store, admin, service):
        if not token(admin) or not token(service) or admin == service:
            raise ValueError("Distinct random administrator and service secrets required")
        self.store, self.admin, self.service = store, admin, service

    def handle(self, env):
        path = env.get("PATH_INFO", "")
        require(not env.get("QUERY_STRING"), 400, "query_not_supported")
        if path == "/healthz":
            require(env.get("REQUEST_METHOD") == "GET", 405, "method_not_allowed")
            with self.store.transaction() as db:
                db.execute("SELECT 1").fetchone()
            return 200, {"ok": True}
        require(path in ADMIN or path in SERVICE or path in PILOT, 404, "unknown_endpoint")
        require(env.get("REQUEST_METHOD") == "POST", 405, "method_not_allowed")
        auth = env.get("HTTP_AUTHORIZATION", "")
        require(isinstance(auth, str) and auth.startswith("Bearer ") and token(auth[7:]),
                401, "unauthorized")
        credential = auth[7:]
        if path not in PILOT:
            expected = self.admin if path in ADMIN else self.service
            require(hmac.compare_digest(credential, expected), 401, "unauthorized")
            credential = None
        require(not env.get("HTTP_TRANSFER_ENCODING"), 400, "unsupported_transfer_encoding")
        require(env.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() == "application/json",
                415, "expected_json")
        size = env.get("CONTENT_LENGTH", "")
        require(isinstance(size, str) and re.fullmatch(r"[0-9]{1,8}", size),
                411, "content_length_required")
        size = int(size)
        require(0 < size <= MAX_BODY, 413, "body_size")
        raw = env["wsgi.input"].read(size)
        require(len(raw) == size, 400, "incomplete_body")
        return dispatch(self.store, path, strict_json(raw), credential=credential)

    def __call__(self, env, start_response):
        try:
            status, result = self.handle(env)
        except Rejected as exc:
            status, result = exc.status, {"error": exc.reason}
        except (sqlite3.Error, OSError):
            status, result = 503, {"error": "service_unavailable"}
        raw = json.dumps(result, separators=(",", ":"), allow_nan=False).encode("utf-8")
        headers = [("Content-Type", "application/json"), ("Content-Length", str(len(raw))),
                   ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")]
        if status == 405:
            headers.append(("Allow", "GET" if env.get("PATH_INFO") == "/healthz" else "POST"))
        start_response(f"{status} {STATUS[status]}", headers)
        return [raw]


def load_secret(name):
    # File-only production configuration; no fallback to insecure defaults.
    from pathlib import Path
    path = os.environ.get(name)
    if not path:
        raise ValueError(f"Missing {name}")
    with Path(path).open("rb") as file:
        value = file.read(258).decode("ascii").strip()
    if not token(value):
        raise ValueError(f"Invalid secret in {name}")
    return value


def create_app():
    db = os.environ.get("PULSE_DB")
    policies = os.environ.get("PULSE_APPROVED_POLICIES", "").split(",")
    if not db or not policies or any(not re.fullmatch(r"[0-9a-f]{64}", p) for p in policies):
        raise ValueError("PULSE_DB and explicit PULSE_APPROVED_POLICIES required")
    if any(p == "0"*64 for p in policies):
        raise ValueError("Placeholder policy is not permitted")
    from pulse.pilot_client import UNSCORED
    if UNSCORED in policies:
        raise ValueError("No-model policy is not permitted in hardened deployment")
    return Gateway(Store(db, approved_policies=frozenset(policies)),
                   load_secret("PULSE_ADMIN_TOKEN_FILE"), load_secret("PULSE_SERVICE_TOKEN_FILE"))
