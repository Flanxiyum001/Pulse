import copy
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import public_bytes, sign
from pulse.verification_api import Store, Rejected, assess, strict_json, make_server

WINDOW = {"window_s": 5.0, "motion": {"event_count": 40}, "keys": {"keystroke_count": 2},
          "injected_count": 0}


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "state.db"
        self.now = 1000
        self.store = Store(self.path, clock=lambda: self.now)
        self.key = Ed25519PrivateKey.generate()
        self.kid = self.store.enroll(public_bytes(self.key.public_key()).hex())
        self.store.authorize("session", self.kid)

    def envelope(self, challenge=None):
        c = challenge or self.store.issue("session", self.kid)
        return sign(self.key, c, WINDOW)

    def verify(self, e, store=None):
        return (store or self.store).verify("session", self.kid, e)["valid"]

    def test_persistence_and_replay(self):
        e = self.envelope()
        restarted = Store(self.path, clock=lambda: self.now)
        self.assertTrue(self.verify(e, restarted))
        self.assertFalse(self.verify(e, Store(self.path, clock=lambda: self.now)))

    def test_concurrent_connections(self):
        e = self.envelope()
        stores = [Store(self.path, clock=lambda: self.now) for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(lambda s: self.verify(e, s), stores)), 1)

    def test_tamper(self):
        e = self.envelope()
        bad = copy.deepcopy(e)
        bad["window"]["motion"]["event_count"] = 41
        self.assertFalse(self.verify(bad))
        self.assertTrue(self.verify(e))

    def test_expired(self):
        e = self.envelope()
        self.now += 30
        self.assertFalse(self.verify(e))

    def test_session_binding(self):
        other = Ed25519PrivateKey.generate()
        kid = self.store.enroll(public_bytes(other.public_key()).hex())
        with self.assertRaises(Rejected):
            self.store.issue("session", kid)
        with self.assertRaises(Rejected):
            self.store.issue("unknown", self.kid)

    def test_revocation(self):
        e = self.envelope()
        self.store.revoke(self.kid)
        with self.assertRaises(Rejected):
            self.verify(e)
        with self.assertRaises(Rejected):
            self.store.enroll(public_bytes(self.key.public_key()).hex())

    def test_closed_session(self):
        self.store.close("session")
        with self.assertRaises(Rejected):
            self.store.issue("session", self.kid)
        with self.assertRaises(Rejected):
            self.store.authorize("session", self.kid)

    def test_pending_limit(self):
        for _ in range(4):
            self.store.issue("session", self.kid)
        with self.assertRaises(Rejected) as exc:
            self.store.issue("session", self.kid)
        self.assertEqual(exc.exception.status, 429)

    def test_strict_json(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'not-json'):
            with self.assertRaises(Rejected):
                strict_json(raw)

    def test_http_flow(self):
        admin, service = "a"*32, "b"*32
        server = make_server(self.store, admin, service, 0)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()

        def post(path, data, auth):
            conn = HTTPConnection(*server.server_address, timeout=5)
            try:
                conn.request("POST", path, json.dumps(data), {"Content-Type": "application/json", "Authorization": "Bearer "+auth})
                response = conn.getresponse()
                return response.status, json.loads(response.read())
            finally:
                conn.close()

        try:
            ctx = {"session_id": "session", "key_id": self.kid}
            self.assertEqual(post("/v1/challenges", ctx, admin)[0], 401)
            self.assertEqual(post("/v1/keys/revoke", {"key_id": self.kid}, service)[0], 401)
            self.assertEqual(post("/v1/challenges", {"session_id": "other", "key_id": self.kid}, service)[0], 403)
            status, c = post("/v1/challenges", ctx, service)
            self.assertEqual(status, 201)
            body = dict(ctx, envelope=self.envelope(c))
            ok = post("/v1/verify", body, service)[1]
            self.assertTrue(ok["valid"])
            self.assertEqual(ok["assessment"]["result"], "not_scored")
            replay = post("/v1/verify", body, service)[1]
            self.assertFalse(replay["valid"])
            self.assertIsNone(replay["assessment"])
            # Reject the oversized declared body before sending it. Sending the
            # whole body races with the server's intentional early close on Windows.
            conn = HTTPConnection(*server.server_address, timeout=5)
            try:
                conn.putrequest("POST", "/v1/verify")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Authorization", "Bearer "+service)
                conn.putheader("Content-Length", "17000")
                conn.endheaders()
                response = conn.getresponse()
                self.assertEqual(response.status, 413)
                self.assertEqual(json.loads(response.read()), {"error": "body_size"})
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)


    def test_challenge_is_version_2(self):
        self.assertEqual(self.store.issue("session", self.kid)["version"], 2)


class AssessTests(unittest.TestCase):
    class Scorer:
        limit = 8.0

        class model:
            @staticmethod
            def to_dict():
                return {"version": 3}

        def __init__(self, score):
            self.score = score

        def __call__(self, window):
            if self.score == "error":
                raise ValueError("bad")
            return self.score

    def test_results(self):
        self.assertEqual(assess(WINDOW)["result"], "not_scored")
        self.assertEqual(assess(WINDOW, self.Scorer(0.9))["result"], "consistent_with_live_input")
        low = assess(WINDOW, self.Scorer(0.2))
        self.assertEqual((low["result"], low["score_bps"]), ("needs_review", 2000))
        self.assertEqual(assess(WINDOW, self.Scorer(None))["result"], "insufficient_input")
        self.assertEqual(assess(WINDOW, self.Scorer("error"))["result"], "invalid_window")
        self.assertRegex(assess(WINDOW, self.Scorer(0.9))["policy_sha256"], "^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
