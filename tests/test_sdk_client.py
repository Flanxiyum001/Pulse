import json
import os
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.client import Client, SDKError
from pulse.session_attestation import public_bytes, sign
from pulse.verification_api import Store, make_server

VECTOR = json.loads((Path(__file__).parent/"fixtures/attestation-v1.json").read_text())
CLAIM = VECTOR["claim"]


class ClientTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name)/"db.sqlite", approved_policies={"a"*64})
        self.key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTOR["seed_hex"]))
        self.kid = self.store.enroll(public_bytes(self.key.public_key()).hex())
        self.store.authorize("sdk-vector", self.kid)
        self.token = self.store.mint_pilot("sdk-vector", self.kid)["token"]

    def server(self, tls=False):
        server = make_server(self.store, "a"*32, "b"*32, 0)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(os.environ["SDK_CERT"], os.environ["SDK_KEY"])
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}"

    def client(self, origin, **kw):
        return Client(origin, "sdk-vector", self.key, self.token, **kw)

    def test_signature_vector(self):
        self.assertEqual(self.kid, VECTOR["challenge"]["key_id"])
        self.assertEqual(sign(self.key, VECTOR["challenge"], CLAIM)["signature"], VECTOR["signature"])

    def test_local_flow(self):
        c = self.client(self.server(), allow_loopback_http=True)
        self.assertEqual(c.submit_claim(CLAIM, consent=True), {"valid":True,"reason":"ok"})
        self.assertEqual(c.submit_claim(dict(CLAIM,policy_sha256="b"*64),consent=True),
                         {"valid":False,"reason":"policy_not_approved"})

    def test_no_consent(self):
        c = self.client("https://example.com")
        with patch.object(c, "_post") as post:
            with self.assertRaises(SDKError):
                c.submit_claim(CLAIM)
            post.assert_not_called()

    def test_invalid_origin(self):
        for origin in ("http://127.0.0.1","http://example.com","https://user@example.com",
                       "https://example.com/path","https://example.com?x=1","https://example.com:0"):
            with self.assertRaises(ValueError):
                self.client(origin)
        with self.assertRaises(ValueError):
            self.client("http://example.com", allow_loopback_http=True)

    def test_context_mismatch(self):
        c = self.client("https://example.com")
        with patch.object(c,"_post",return_value=dict(VECTOR["challenge"],session_id="other")) as post:
            with self.assertRaises(SDKError):
                c.submit_claim(CLAIM,consent=True)
            self.assertEqual(post.call_count,1)

    def test_inconsistent_verdict(self):
        c = self.client("https://example.com")
        with patch.object(c,"_post",side_effect=[VECTOR["challenge"],{"valid":True,"reason":"bad_signature"}]):
            with self.assertRaises(SDKError):
                c.submit_claim(CLAIM,consent=True)

    @unittest.skipUnless(os.getenv("SDK_CERT") and os.getenv("SDK_KEY"),"TLS fixture supplied by SDK CI")
    def test_verified_tls(self):
        origin = self.server(tls=True)
        with self.assertRaises(SDKError):
            self.client(origin).submit_claim(CLAIM,consent=True)
        c = self.client(origin,ca_file=os.environ["SDK_CERT"])
        self.assertTrue(c.submit_claim(CLAIM,consent=True)["valid"])


if __name__ == "__main__":
    unittest.main()
