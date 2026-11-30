import json
import tempfile
import threading
import unittest
from pathlib import Path
from http.client import HTTPConnection
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse import tournament
from pulse.pilot_client import PilotClient, PilotError, generate_key, read_key, run_capture, provision
from pulse.session_attestation import public_bytes
from pulse.verification_api import Store, make_server


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1000
        self.store = Store(Path(self.tmp.name)/"db.sqlite", clock=lambda: self.now)
        self.key = Ed25519PrivateKey.generate()
        self.kid = self.store.enroll(public_bytes(self.key.public_key()).hex())
        self.store.authorize("pilot", self.kid)
        tournament.create(self.store, "independent")
        tournament.register(self.store, "independent", "p01", "pilot", consent=True)
        self.server = make_server(self.store, "a"*32, "b"*32, 0)
        worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port

    def post(self, path, body, credential):
        c = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.request("POST", path, json.dumps(body), {"Authorization":"Bearer "+credential,
                      "Content-Type":"application/json"})
            r = c.getresponse()
            return r.status, json.loads(r.read())
        finally:
            c.close()

    def mint(self):
        status, value = self.post("/v1/pilot/credentials", {"session_id":"pilot","key_id":self.kid}, "a"*32)
        self.assertEqual(status, 201)
        return value["token"]

    def client(self, credential):
        return PilotClient(self.port, "pilot", self.key, credential)

    def test_end_to_end_without_model(self):
        result = self.client(self.mint()).submit({"raw":"never transmitted"}, consent=True)
        self.assertTrue(result["valid"])
        row = tournament.roster(self.store, "independent")[0]
        self.assertEqual(row["status"], "recent")
        self.assertEqual(row["label"], "uncertain")

    def test_no_consent_no_requests(self):
        c = self.client(self.mint())
        c.post = Mock()
        with self.assertRaises(PilotError):
            c.submit({})
        c.post.assert_not_called()

    def test_scoped_token(self):
        credential = self.mint()
        self.store.authorize("other", self.kid)
        status, _ = self.post("/v1/pilot/challenges", {"session_id":"other","key_id":self.kid}, credential)
        self.assertEqual(status, 401)
        for route in ("/v1/challenges", "/v1/pilot/credentials"):
            status, _ = self.post(route, {"session_id":"pilot","key_id":self.kid}, credential)
            self.assertEqual(status, 401)

    def test_rotation_and_expiry(self):
        old = self.mint()
        fresh = self.mint()
        with self.assertRaises(PilotError):
            self.client(old).submit({}, consent=True)
        self.now += 7200
        with self.assertRaises(PilotError):
            self.client(fresh).submit({}, consent=True)

    def test_withdrawal(self):
        credential = self.mint()
        tournament.remove(self.store, "independent", "p01")
        with self.assertRaises(PilotError):
            self.client(credential).submit({}, consent=True)

    def test_key_storage(self):
        path = Path(self.tmp.name)/"key.pem"
        pub = generate_key(path, "long-test-passphrase")
        self.assertIn(b"ENCRYPTED PRIVATE KEY", path.read_bytes())
        self.assertEqual(public_bytes(read_key(path, "long-test-passphrase").public_key()).hex(), pub)
        with self.assertRaises(FileExistsError):
            generate_key(path, "long-test-passphrase")

    def test_operator_provision_and_rotate(self):
        key = Ed25519PrivateKey.generate()
        pub = public_bytes(key.public_key()).hex()
        first = provision(self.port, "new-session", pub, "a"*32)["token"]
        tournament.register(self.store, "independent", "p02", "new-session", consent=True)
        c = PilotClient(self.port, "new-session", key, first)
        self.assertTrue(c.submit({}, consent=True)["valid"])
        second = provision(self.port, "new-session", pub, "a"*32, rotate=True)["token"]
        with self.assertRaises(PilotError):
            c.submit({}, consent=True)
        self.assertTrue(PilotClient(self.port, "new-session", key, second).submit({}, consent=True)["valid"])

    def test_capture_cleanup_on_failure(self):
        capture = Mock()
        client = Mock()
        client.submit.side_effect = PilotError("test")
        with self.assertRaises(PilotError):
            run_capture(client, capture, consent=True, windows=1)
        capture.stop.assert_called_once()

    def test_capture_refuses_without_consent(self):
        capture = Mock()
        with self.assertRaises(PilotError):
            run_capture(Mock(), capture)
        capture.start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
