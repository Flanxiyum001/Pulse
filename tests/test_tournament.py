import base64
import copy
import json
import re
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse import tournament
from pulse.dashboard import make_dashboard, render
from pulse.discord_notify import payload, publish
from pulse.session_attestation import public_bytes, sign
from pulse.verification_api import Rejected, Store


WINDOW = {"window_s": 5.0, "motion": {"event_count": 40}, "keys": {"keystroke_count": 2},
          "injected_count": 0}
SCORES = {"human_like": 0.9, "needs_review": 0.25, "uncertain": None}


class StubScorer:
    """Stands in for HybridScorer; the server, not the client, picks the label."""
    limit = 8.0
    score = None

    class model:
        @staticmethod
        def to_dict():
            return {"version": 3}

    def __call__(self, window):
        return self.score


class TournamentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1000
        self.store = Store(Path(self.temp.name) / "state.db", clock=lambda: self.now)
        self.key = Ed25519PrivateKey.generate()
        self.kid = self.store.enroll(public_bytes(self.key.public_key()).hex())
        self.store.authorize("session", self.kid)
        tournament.create(self.store, "cup")
        self.scorer = StubScorer()

    def register(self):
        tournament.register(self.store, "cup", "player", "session", consent=True)

    def receipt(self, label="needs_review"):
        """Sign a window; the stub scorer makes the *server* assign ``label``."""
        self.scorer.score = SCORES[label]
        challenge = self.store.issue("session", self.kid)
        return sign(self.key, challenge, WINDOW)

    def verify(self, envelope, scorer="default"):
        scorer = self.scorer if scorer == "default" else scorer
        return self.store.verify("session", self.kid, envelope, scorer)["valid"]

    def row(self):
        return tournament.roster(self.store, "cup")[0]

    def test_consent_required(self):
        with self.assertRaises(Rejected):
            tournament.register(self.store, "cup", "player", "session")
        self.assertEqual(tournament.roster(self.store, "cup"), [])

    def test_session_authorization_required(self):
        with self.assertRaises(Rejected):
            tournament.register(self.store, "cup", "player", "unknown", consent=True)

    def test_unique_roster_binding(self):
        self.register()
        tournament.create(self.store, "other")
        with self.assertRaises(Rejected):
            tournament.register(self.store, "other", "other-player", "session", consent=True)

    def test_verified_receipt_and_replay(self):
        self.register()
        self.assertEqual(self.row()["status"], "awaiting")
        e = self.receipt()
        tampered = copy.deepcopy(e)
        tampered["window"]["injected_count"] = 3
        self.assertFalse(self.verify(tampered))
        self.assertEqual(self.row()["status"], "awaiting")
        self.assertTrue(self.verify(e))
        self.assertEqual(self.row()["status"], "recent")
        self.assertEqual(self.row()["label"], "needs_review")
        self.now += 2
        self.assertFalse(self.verify(e))
        self.assertEqual(self.row()["accepted_at"], 1000)
        self.assertEqual(self.row()["receipt_seq"], 1)

    def test_label_comes_from_server_scoring(self):
        self.register()
        self.assertTrue(self.verify(self.receipt("human_like")))
        self.assertEqual(self.row()["label"], "human_like")
        self.assertTrue(self.verify(self.receipt("needs_review")))
        self.assertEqual(self.row()["label"], "needs_review")
        self.assertTrue(self.verify(self.receipt(), scorer=None))  # no model loaded
        self.assertEqual(self.row()["label"], "uncertain")

    def test_no_retroactive_or_unregistered_receipts(self):
        self.assertTrue(self.verify(self.receipt()))
        self.register()
        self.assertEqual(self.row()["status"], "awaiting")

    def test_freshness_boundary_and_clock_rollback(self):
        self.register()
        self.assertTrue(self.verify(self.receipt()))
        self.now = 999
        self.assertEqual(self.row()["status"], "stale")
        self.now = 1059
        self.assertEqual(self.row()["status"], "recent")
        self.now = 1060
        self.assertEqual(self.row()["status"], "stale")

    def test_manual_acknowledgement_is_receipt_specific(self):
        self.register()
        self.assertTrue(self.verify(self.receipt()))
        tournament.acknowledge(self.store, "cup", "player", 1)
        self.assertTrue(self.row()["acknowledged"])
        self.assertEqual(self.row()["label"], "needs_review")
        self.assertTrue(self.verify(self.receipt()))
        self.assertFalse(self.row()["acknowledged"])
        with self.assertRaises(Rejected):
            tournament.acknowledge(self.store, "cup", "player", 1)

    def test_revoke_closes_display_status(self):
        self.register()
        self.assertTrue(self.verify(self.receipt("human_like")))
        self.store.revoke(self.kid)
        self.assertEqual(self.row()["status"], "closed")

    def test_withdrawal_removes_evidence_and_closes_session(self):
        self.register()
        self.assertTrue(self.verify(self.receipt()))
        pending = self.receipt()
        tournament.remove(self.store, "cup", "player")
        self.assertEqual(tournament.roster(self.store, "cup"), [])
        with self.assertRaises(Rejected):
            self.verify(pending)
        with self.assertRaises(Rejected):
            self.store.issue("session", self.kid)

    def test_dashboard_shows_evidence_not_certification(self):
        self.register()
        self.assertTrue(self.verify(self.receipt()))
        page = render(self.store, "cup", "csrf")
        self.assertIn("not proof of human presence", page)
        self.assertIn("Needs review", page)
        self.assertIn("Acknowledge latest", page)
        self.assertNotIn(self.kid, page)
        self.assertIn("Withdraw / close", page)

    def test_dashboard_auth_and_csrf(self):
        password = "p"*32
        auth = "Basic "+base64.b64encode(("organizer:"+password).encode()).decode()
        server = make_dashboard(self.store, password, 0)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        origin = f"http://127.0.0.1:{server.server_port}"

        def request(method, path, headers=None, body=None):
            conn = HTTPConnection(*server.server_address, timeout=5)
            try:
                conn.request(method, path, body, headers or {})
                response = conn.getresponse()
                return response.status, response.read().decode()
            finally:
                conn.close()

        try:
            self.assertEqual(request("GET", "/")[0], 401)
            self.assertEqual(request("GET", "/", {"Authorization": auth, "Host": "evil.example"})[0], 403)
            status, page = request("GET", "/", {"Authorization": auth})
            self.assertEqual(status, 200)
            csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
            headers = {"Authorization": auth, "Origin": origin, "Content-Type": "application/x-www-form-urlencoded"}
            body = urlencode({"csrf": csrf, "tournament": "cup", "player": "player", "session": "session", "consent": "yes"})
            self.assertEqual(request("POST", "/register", dict(headers, Origin="https://evil.example"), body)[0], 403)
            self.assertEqual(request("POST", "/register", headers, body.replace(csrf, "wrong"))[0], 403)
            self.assertEqual(request("POST", "/register", headers, body)[0], 303)
            self.assertEqual(self.row()["player_id"], "player")
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)

    def test_discord_aggregate_only(self):
        self.register()
        self.assertTrue(self.verify(self.receipt()))
        counts = tournament.summary(self.store, "cup")
        message = payload(counts)
        self.assertEqual(counts["pending_review"], 1)
        self.assertNotIn("player", message["content"])
        self.assertNotIn("needs_review", message["content"])
        self.assertNotIn(self.kid, message["content"])
        self.assertEqual(message["allowed_mentions"], {"parse": []})

    def test_discord_transport_mocked(self):
        calls = []
        class Response:
            status = 200
        class Connection:
            def request(self, method, path, body, headers):
                calls.append((method, path, json.loads(body), headers))
            def getresponse(self):
                return Response()
            def close(self):
                pass
        def connect(host, timeout):
            self.assertEqual(host, "discord.com")
            self.assertEqual(timeout, 10)
            return Connection()
        publish("123456789012345678", "a"*32, tournament.summary(self.store, "cup"), connect=connect)
        self.assertEqual(calls[0][0:2], ("POST", "/api/v10/channels/123456789012345678/messages"))
        self.assertEqual(calls[0][3]["Authorization"], "Bot "+"a"*32)
        self.assertEqual(calls[0][2]["allowed_mentions"], {"parse": []})


if __name__ == "__main__":
    unittest.main()
