"""Authenticated verification API with durable SQLite challenge state.

Devices sign window evidence (see ``pulse.session_attestation``); this
service checks key, session, challenge freshness, single use and signature in
one transaction, then scores the signed window itself. Window evidence is
scored in memory and never stored.

    PULSE_ADMIN_TOKEN=... PULSE_SERVICE_TOKEN=... \
        python -m pulse.verification_api --db private/verification.db --model private/model.json
"""
import argparse
import hmac
import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pulse import __version__
from pulse.session_attestation import (VERSION, _hex, _message, _session,
                                       key_id, policy_digest, parse_public, verify_signature)

MAX_BODY = 16384


# Server assessment result -> label stored for registered tournament players.
DASHBOARD_LABELS = {"consistent_with_live_input": "human_like",
                    "needs_review": "needs_review"}


def _invalid(reason):
    return {"valid": False, "reason": reason, "assessment": None}


class Rejected(Exception):
    def __init__(self, status, reason):
        self.status, self.reason = status, reason


def require(condition, status=400, reason="invalid_request"):
    if not condition:
        raise Rejected(status, reason)


def fields(data, names):
    require(isinstance(data, dict) and set(data) == set(names))


def strict_json(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            require(k not in result, reason="duplicate_json_key")
            result[k] = v
        return result

    def constant(_):
        raise Rejected(400, "invalid_json")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeError, ValueError, RecursionError):
        raise Rejected(400, "invalid_json") from None


class Store:
    def __init__(self, path, *, ttl=30, limit=4096, clock=time.time, authority=None):
        require(type(ttl) is int and 1 <= ttl <= 120)
        require(type(limit) is int and limit > 0)
        require(str(path) != ":memory:")
        self.path, self.ttl, self.limit, self.clock = str(path), ttl, limit, clock
        self.authority = authority
        with self.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS keys (id TEXT PRIMARY KEY, public BLOB NOT NULL, active INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, key_id TEXT NOT NULL REFERENCES keys(id), active INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS pending (nonce TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id), key_id TEXT NOT NULL REFERENCES keys(id), issued INTEGER NOT NULL, expires INTEGER NOT NULL)")
            db.execute("""CREATE TABLE IF NOT EXISTS participant_tokens (
                session_id TEXT PRIMARY KEY REFERENCES sessions(id),
                digest TEXT NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS pending_session ON pending(session_id)")
            db.execute("CREATE INDEX IF NOT EXISTS pending_expiry ON pending(expires)")
            db.execute("""CREATE TABLE IF NOT EXISTS tournaments (
                id TEXT PRIMARY KEY)""")
            db.execute("""CREATE TABLE IF NOT EXISTS tournament_players (
                tournament_id TEXT NOT NULL REFERENCES tournaments(id),
                player_id TEXT NOT NULL, session_id TEXT NOT NULL UNIQUE REFERENCES sessions(id),
                consent_at INTEGER NOT NULL, accepted_at INTEGER,
                label TEXT, receipt_seq INTEGER NOT NULL DEFAULT 0,
                reviewed_seq INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(tournament_id, player_id))""")

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def now(self):
        value = int(self.clock())
        require(0 <= value <= 2**53-121, 503, "clock_unavailable")
        return value

    def enroll(self, raw_hex, *, p256=False):
        require(_hex(raw_hex, 130 if p256 else 64))
        raw = bytes.fromhex(raw_hex)
        try:
            kid = key_id(parse_public(raw))
        except ValueError:
            raise Rejected(400, "invalid_public_key") from None
        with self.transaction() as db:
            row = db.execute("SELECT active FROM keys WHERE id=?", (kid,)).fetchone()
            require(row is None or row[0] == 1, 409, "key_revoked")
            db.execute("INSERT OR IGNORE INTO keys VALUES (?, ?, 1)", (kid, raw))
        return kid

    def revoke(self, kid):
        require(_hex(kid, 64))
        with self.transaction() as db:
            require(db.execute("UPDATE keys SET active=0 WHERE id=?", (kid,)).rowcount == 1, 404, "unknown_key")
            db.execute("UPDATE sessions SET active=0 WHERE key_id=?", (kid,))
            db.execute("DELETE FROM pending WHERE key_id=?", (kid,))
            db.execute("DELETE FROM participant_tokens WHERE session_id IN (SELECT id FROM sessions WHERE key_id=?)", (kid,))

    def authorize(self, session, kid):
        require(_session(session) and _hex(kid, 64))
        with self.transaction() as db:
            require(db.execute("SELECT 1 FROM keys WHERE id=? AND active=1", (kid,)).fetchone(), 403, "key_not_active")
            require(not db.execute("SELECT 1 FROM sessions WHERE id=?", (session,)).fetchone(), 409, "session_exists")
            db.execute("INSERT INTO sessions VALUES (?, ?, 1)", (session, kid))

    def close(self, session):
        require(_session(session))
        with self.transaction() as db:
            require(db.execute("UPDATE sessions SET active=0 WHERE id=?", (session,)).rowcount == 1, 404, "unknown_session")
            db.execute("DELETE FROM pending WHERE session_id=?", (session,))
            db.execute("DELETE FROM participant_tokens WHERE session_id=?", (session,))

    @staticmethod
    def authorized_key(db, session, kid):
        require(_session(session) and _hex(kid, 64))
        row = db.execute("SELECT k.public FROM sessions s JOIN keys k ON k.id=s.key_id WHERE s.id=? AND k.id=? AND s.active=1 AND k.active=1", (session, kid)).fetchone()
        require(row is not None, 403, "session_not_authorized")
        return parse_public(row[0])

    def mint_participant(self, session, kid):
        with self.transaction() as db:
            self.authorized_key(db, session, kid)
            secret = secrets.token_urlsafe(32)
            now = self.now()
            db.execute("""INSERT INTO participant_tokens VALUES (?,?,?,?)
                ON CONFLICT(session_id) DO UPDATE SET digest=excluded.digest,
                    issued=excluded.issued, expires=excluded.expires""",
                (session, hashlib.sha256(secret.encode("ascii")).hexdigest(), now, now+7200))
            db.execute("DELETE FROM pending WHERE session_id=?", (session,))
            return {"token": secret, "expires_at": now+7200}

    def _check_participant(self, db, session, credential):
        if credential is None:
            return  # only trusted service path
        require(token(credential), 401, "unauthorized")
        row = db.execute("SELECT digest,issued,expires FROM participant_tokens WHERE session_id=?", (session,)).fetchone()
        require(row is not None and row[1] <= self.now() < row[2] and
                hmac.compare_digest(row[0], hashlib.sha256(credential.encode("ascii")).hexdigest()),
                401, "unauthorized")

    def issue(self, session, kid, *, credential=None):
        with self.transaction() as db:
            self.authorized_key(db, session, kid)
            self._check_participant(db, session, credential)
            now = self.now()
            db.execute("DELETE FROM pending WHERE expires<=? OR issued>?", (now, now))
            require(db.execute("SELECT count(*) FROM pending").fetchone()[0] < self.limit, 429, "challenge_capacity")
            require(db.execute("SELECT count(*) FROM pending WHERE session_id=?", (session,)).fetchone()[0] < 4, 429, "session_capacity")
            nonce = secrets.token_hex(32)
            db.execute("INSERT INTO pending VALUES (?, ?, ?, ?, ?)", (nonce, session, kid, now, now+self.ttl))
            return {"version": VERSION, "session_id": session, "key_id": kid, "nonce": nonce,
                    "issued_at": now, "expires_at": now+self.ttl}

    def verify(self, session, kid, envelope, scorer=None, threshold=0.5, *, credential=None, assertion=None):
        """Check and consume the challenge, then score the signed window.

        Returns {"valid", "reason", "assessment"}. Registered tournament
        players get the *server-computed* label recorded in the same
        transaction that consumes the nonce.
        """
        fields(envelope, ("challenge", "window", "signature"))
        c, window, signature = envelope["challenge"], envelope["window"], envelope["signature"]
        try:
            message = _message(c, window)
        except (ValueError, TypeError, KeyError, OverflowError):
            raise Rejected(400, "malformed_attestation") from None
        require(_hex(signature, 128), reason="malformed_signature")
        require(c["session_id"] == session and c["key_id"] == kid, 403, "context_mismatch")
        with self.transaction() as db:
            key = self.authorized_key(db, session, kid)
            self._check_participant(db, session, credential)
            row = db.execute("SELECT session_id, key_id, issued, expires FROM pending WHERE nonce=?", (c["nonce"],)).fetchone()
            now = self.now()
            if row is None or not row[2] <= now < row[3]:
                if row is not None:
                    db.execute("DELETE FROM pending WHERE nonce=?", (c["nonce"],))
                return _invalid("unknown_expired_or_used_nonce")
            if row != (session, kid, c["issued_at"], c["expires_at"]):
                return _invalid("challenge_mismatch")
            if self.authority is not None:
                from cryptography.hazmat.primitives.asymmetric import ec
                if not isinstance(key, ec.EllipticCurvePublicKey) or not self.authority.verify(assertion,c,now):
                    return _invalid("device_attestation_required")
            elif assertion is not None:
                return _invalid("authority_not_configured")
            try:
                verify_signature(key, bytes.fromhex(signature), message)
            except InvalidSignature:
                return _invalid("bad_signature")
            accepted_at = self.now()
            if not row[2] <= accepted_at < row[3]:
                db.execute("DELETE FROM pending WHERE nonce=?", (c["nonce"],))
                return _invalid("unknown_expired_or_used_nonce")
            assessment = assess(window, scorer, threshold)
            accepted_at = self.now()
            if not row[2] <= accepted_at < row[3]:
                db.execute("DELETE FROM pending WHERE nonce=?", (c["nonce"],))
                return _invalid("unknown_expired_or_used_nonce")
            if credential is not None:
                self._check_participant(db, session, credential)
            if self.authority is not None and not self.authority.verify(assertion,c,self.now()):
                return _invalid("device_attestation_required")
            db.execute("DELETE FROM pending WHERE nonce=?", (c["nonce"],))
            # Record minimal evidence only for explicitly registered players.
            # The receipt and nonce consumption commit together.
            db.execute("""UPDATE tournament_players SET accepted_at=?, label=?,
                receipt_seq=receipt_seq+1 WHERE session_id=?""",
                       (accepted_at, DASHBOARD_LABELS.get(assessment["result"], "uncertain"),
                        session))
            return {"valid": True, "reason": "ok", "assessment": assessment}


def assess(window, scorer=None, threshold=0.5):
    """Score signed window evidence. Evidence for review, never a verdict."""
    if scorer is None:
        return {"result": "not_scored", "score_bps": None, "policy_sha256": None}
    digest = policy_digest(scorer, threshold)
    try:
        score = scorer(window)
        if score is not None and (type(score) not in (int,float) or not math.isfinite(score) or not 0 <= score <= 1):
            raise ValueError("Invalid score")
    except (ValueError, KeyError, TypeError, OverflowError):
        return {"result": "invalid_window", "score_bps": None, "policy_sha256": digest}
    if score is None:
        result = "insufficient_input"
    else:
        result = "consistent_with_live_input" if score > threshold else "needs_review"
    return {"result": result,
            "score_bps": None if score is None else round(score * 10000),
            "policy_sha256": digest}


ADMIN = {
    "/v1/keys": ("public_key",),
    "/v1/keys/p256": ("public_key",),
    "/v1/keys/revoke": ("key_id",),
    "/v1/sessions": ("session_id", "key_id"),
    "/v1/sessions/close": ("session_id",),
    "/v1/participant/token": ("session_id", "key_id"),
}
SERVICE = {
    "/v1/challenges": ("session_id", "key_id"),
    "/v1/verify": ("session_id", "key_id", "envelope"),
    "/v1/attested-verify": ("session_id", "key_id", "envelope", "assertion"),
}


PARTICIPANT = {
    "/v1/participant/challenges": ("session_id", "key_id"),
    "/v1/participant/verify": ("session_id", "key_id", "envelope"),
    "/v1/participant/attested-verify": ("session_id", "key_id", "envelope", "assertion"),
}


def dispatch(store, path, data, scorer=None, threshold=0.5, *, credential=None):
    fields(data, (ADMIN | SERVICE | PARTICIPANT)[path])
    if path.endswith("/attested-verify"):
        if store.authority is None:
            return 200, _invalid("authority_not_configured")
        if data["assertion"] is None:
            return 200, _invalid("device_attestation_required")
    if path == "/v1/participant/token":
        return 201, store.mint_participant(data["session_id"], data["key_id"])
    if path in PARTICIPANT:
        require(token(credential), 401, "unauthorized")
        if path.endswith("/challenges"):
            return 201, store.issue(data["session_id"], data["key_id"], credential=credential)
        return 200, store.verify(data["session_id"], data["key_id"], data["envelope"],
                                 scorer, threshold, credential=credential, assertion=data.get("assertion"))
    if path in ("/v1/keys", "/v1/keys/p256"):
        return 201, {"key_id": store.enroll(data["public_key"], p256=path.endswith("/p256"))}
    if path == "/v1/keys/revoke":
        store.revoke(data["key_id"])
    elif path == "/v1/sessions":
        store.authorize(data["session_id"], data["key_id"])
        return 201, {"authorized": True}
    elif path == "/v1/sessions/close":
        store.close(data["session_id"])
    elif path == "/v1/challenges":
        return 201, store.issue(data["session_id"], data["key_id"])
    elif path in ("/v1/verify", "/v1/attested-verify"):
        return 200, store.verify(data["session_id"], data["key_id"], data["envelope"],
                                 scorer, threshold, assertion=data.get("assertion"))
    return 200, {"ok": True}


def token(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{32,256}", value) is not None


def make_server(store, admin_token, service_token, port=8080, *,
                scorer=None, threshold=0.5):
    if type(threshold) not in (int,float) or not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Invalid scoring threshold")
    if not token(admin_token) or not token(service_token) or admin_token == service_token:
        raise ValueError("Distinct random admin and service tokens required")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, *args):
            pass  # No request, header, token or window logging.

        def reply(self, status, data):
            raw = json.dumps(data, separators=(",", ":"), allow_nan=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True

        def do_POST(self):
            try:
                require(self.path in ADMIN or self.path in SERVICE or self.path in PARTICIPANT, 404, "unknown_endpoint")
                expected = admin_token if self.path in ADMIN else service_token
                auth = self.headers.get_all("Authorization") or []
                credential = None
                if self.path in PARTICIPANT:
                    require(len(auth) == 1 and auth[0].startswith("Bearer ") and token(auth[0][7:]), 401, "unauthorized")
                    credential = auth[0][7:]
                else:
                    require(len(auth) == 1 and hmac.compare_digest(auth[0].encode("utf-8"), ("Bearer "+expected).encode("ascii")), 401, "unauthorized")
                require(not self.headers.get_all("Transfer-Encoding"), reason="unsupported_transfer_encoding")
                require(self.headers.get_content_type() == "application/json", 415, "expected_json")
                lengths = self.headers.get_all("Content-Length") or []
                require(len(lengths) == 1 and re.fullmatch(r"[0-9]{1,8}", lengths[0]), 411, "content_length_required")
                size = int(lengths[0])
                require(0 < size <= MAX_BODY, 413, "body_size")
                raw = self.rfile.read(size)
                require(len(raw) == size, reason="incomplete_body")
                status, result = dispatch(store, self.path, strict_json(raw),
                                          scorer, threshold, credential=credential)
            except Rejected as exc:
                status, result = exc.status, {"error": exc.reason}
            except (sqlite3.Error, OSError):
                status, result = 503, {"error": "service_unavailable"}
            self.reply(status, result)

    # Loopback only, intentionally single request at a time. Do not expose directly.
    return HTTPServer(("127.0.0.1", port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--model", help="model.json from `pulse.model train`")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--authority-public-key", help="Pinned Ed25519 authority public key (hex)")
    parser.add_argument("--authority-audience", help="Unique deployment audience")
    args = parser.parse_args()
    if bool(args.authority_public_key) != bool(args.authority_audience):
        parser.error("Both authority options are required")
    authority = None
    if args.authority_public_key:
        from pulse.remote_attestation import AttestationAuthority
        authority = AttestationAuthority(args.authority_public_key,args.authority_audience)
    scorer = None
    if args.model:
        from pulse.model import HybridScorer, load
        scorer = HybridScorer(load(args.model))
    admin = os.environ.get("PULSE_ADMIN_TOKEN")
    service = os.environ.get("PULSE_SERVICE_TOKEN")
    if not token(admin) or not token(service) or admin == service:
        parser.error("Set distinct random PULSE_ADMIN_TOKEN and PULSE_SERVICE_TOKEN")
    with make_server(Store(args.db,authority=authority), admin, service, args.port,
                     scorer=scorer, threshold=args.threshold) as server:
        print(f"Pulse {__version__} verification API listening on "
              f"{server.server_address} (model {'loaded' if scorer else 'not loaded'})")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
