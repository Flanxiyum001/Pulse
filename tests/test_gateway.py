import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse import tournament
from pulse.gateway import Gateway, create_app, load_secret
from pulse.session_attestation import public_bytes, sign
from pulse.verification_api import Store


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name)/"state.db", clock=lambda: 1000,
                           approved_policies={"a"*64})
        self.admin, self.service = "a"*32, "b"*32
        self.app = Gateway(self.store, self.admin, self.service)
        self.key = Ed25519PrivateKey.generate()
        self.kid = self.store.enroll(public_bytes(self.key.public_key()).hex())
        self.store.authorize("pilot", self.kid)
        tournament.create(self.store, "test")
        tournament.register(self.store, "test", "p01", "pilot", consent=True)
        self.credential = self.store.mint_pilot("pilot", self.kid)["token"]
        self.ctx = {"session_id":"pilot", "key_id":self.kid}

    def call(self, path, body=None, credential=None, method="POST", **override):
        raw = body if isinstance(body, bytes) else json.dumps(body or {}).encode()
        env = {"PATH_INFO":path, "REQUEST_METHOD":method, "QUERY_STRING":"",
               "CONTENT_TYPE":"application/json", "CONTENT_LENGTH":str(len(raw)),
               "wsgi.input":io.BytesIO(raw)}
        if credential is not None:
            env["HTTP_AUTHORIZATION"] = "Bearer "+credential
        env.update(override)
        result = []
        def start(status, headers):
            result.extend((int(status.split()[0]), dict(headers)))
        value = json.loads(b"".join(self.app(env, start)))
        return result[0], result[1], value

    def test_health(self):
        status, headers, data = self.call("/healthz", method="GET")
        self.assertEqual((status,data), (200, {"ok":True}))
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_method_and_unknown_route(self):
        self.assertEqual(self.call("/v1/pilot/challenges", method="GET")[0], 405)
        self.assertEqual(self.call("/healthz", method="POST")[0], 405)
        self.assertEqual(self.call("/nope")[0], 404)

    def test_roles(self):
        self.assertEqual(self.call("/v1/keys", {}, self.credential)[0], 401)
        self.assertEqual(self.call("/v1/challenges", self.ctx, self.credential)[0], 401)
        self.assertEqual(self.call("/v1/pilot/challenges", self.ctx, self.service)[0], 401)
        self.assertEqual(self.call("/v1/pilot/challenges", self.ctx)[0], 401)

    def test_strict_wire(self):
        path = "/v1/pilot/challenges"
        self.assertEqual(self.call(path, self.ctx, self.credential, CONTENT_LENGTH="8193")[0], 413)
        self.assertEqual(self.call(path, self.ctx, self.credential, CONTENT_LENGTH="")[0], 411)
        self.assertEqual(self.call(path, self.ctx, self.credential, CONTENT_TYPE="text/plain")[0], 415)
        self.assertEqual(self.call(path, self.ctx, self.credential, HTTP_TRANSFER_ENCODING="chunked")[0], 400)
        self.assertEqual(self.call(path, self.ctx, self.credential, QUERY_STRING="x=1")[0], 400)
        self.assertEqual(self.call(path, b'{"key_id":1,"key_id":2}', self.credential)[0], 400)

    def test_policy_and_replay(self):
        status, _, challenge = self.call("/v1/pilot/challenges", self.ctx, self.credential)
        self.assertEqual(status, 201)
        def envelope(policy):
            return sign(self.key, challenge, {"label":"uncertain", "score_bps":None,
                                               "policy_sha256":policy})
        path = "/v1/pilot/verify"
        bad = dict(self.ctx, envelope=envelope("b"*64))
        self.assertEqual(self.call(path,bad,self.credential)[2],
                         {"valid":False,"reason":"policy_not_approved"})
        self.assertEqual(tournament.roster(self.store,"test")[0]["status"],"awaiting")
        good = dict(self.ctx, envelope=envelope("a"*64))
        self.assertTrue(self.call(path,good,self.credential)[2]["valid"])
        self.assertFalse(self.call(path,good,self.credential)[2]["valid"])
        self.assertEqual(tournament.roster(self.store,"test")[0]["receipt_seq"],1)

    def test_closed_credential_removed(self):
        self.store.close("pilot")
        with self.store.transaction() as db:
            self.assertIsNone(db.execute("SELECT digest FROM pilot_credentials WHERE session_id='pilot'").fetchone())

    def test_revoked_credential_removed(self):
        self.store.revoke(self.kid)
        with self.store.transaction() as db:
            self.assertIsNone(db.execute("SELECT digest FROM pilot_credentials WHERE session_id='pilot'").fetchone())

    def test_withdrawn_credential_removed(self):
        tournament.remove(self.store,"test","p01")
        with self.store.transaction() as db:
            self.assertIsNone(db.execute("SELECT digest FROM pilot_credentials WHERE session_id='pilot'").fetchone())

    def test_secret_file_required(self):
        path = Path(self.temp.name)/"token"
        path.write_text(self.admin+"\n",encoding="ascii")
        with patch.dict("os.environ",{"TEST_SECRET":str(path)},clear=True):
            self.assertEqual(load_secret("TEST_SECRET"), self.admin)
            with self.assertRaises(ValueError):
                load_secret("MISSING")

    def test_startup_fails_closed(self):
        with patch.dict("os.environ",{},clear=True):
            with self.assertRaises(ValueError):
                create_app()
        with patch.dict("os.environ",{"PULSE_DB":str(Path(self.temp.name)/"db"),
                                      "PULSE_APPROVED_POLICIES":"0"*64},clear=True):
            with self.assertRaises(ValueError):
                create_app()


if __name__ == "__main__":
    unittest.main()
