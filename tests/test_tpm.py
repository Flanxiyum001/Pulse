import os
import struct
import sys
import tempfile
import threading
import unittest
import uuid
from contextlib import contextmanager
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils, ed25519
from pulse.session_attestation import Verifier, key_id, public_bytes, sign
from pulse.sdk import PulseAPI, ParticipantClient, PulseError
from pulse.tpm import TPMDeviceKey, TPMError, decode_public, CNG
from pulse.verification_api import Store, make_server

WINDOW={"window_s":5,"motion":{"event_count":0},"keys":{"keystroke_count":0},"injected_count":0}


class SoftwareTestBackend:
    """Test double only. Does not emulate or establish hardware trust."""
    def __init__(self):
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.calls=0
    @contextmanager
    def open(self,name):
        yield self.key
    def validate(self,key):
        return key.public_key()
    def sign(self,key,message):
        self.calls+=1
        r,s=utils.decode_dss_signature(key.sign(message,ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32,"big")+s.to_bytes(32,"big")


class TPMTests(unittest.TestCase):
    def setUp(self):
        self.backend=SoftwareTestBackend()
        self.device=TPMDeviceKey("Pulse-test",backend=self.backend)
        self.verifier=Verifier()
        self.kid=self.verifier.enroll(bytes.fromhex(self.device.public_key_hex))
    def test_p256_roundtrip_and_replay(self):
        c=self.verifier.issue(self.kid,"session")
        e=self.device.sign(c,WINDOW)
        self.assertTrue(self.verifier.verify(e,session_id="session",expected_key_id=self.kid)[0])
        self.assertFalse(self.verifier.verify(e,session_id="session",expected_key_id=self.kid)[0])
    def test_tamper(self):
        e=self.device.sign(self.verifier.issue(self.kid,"session"),WINDOW)
        e["window"]["motion"]["event_count"]=1
        self.assertEqual(self.verifier.verify(e,session_id="session",expected_key_id=self.kid),(False,"bad_signature"))
    def test_wrong_key_no_sign(self):
        c=self.verifier.issue(self.kid,"session")
        c["key_id"]="a"*64
        with self.assertRaises(ValueError):
            self.device.sign(c,WINDOW)
        self.assertEqual(self.backend.calls,0)
    def test_replaced_named_key_rejected(self):
        self.backend.key=ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(TPMError):
            self.device.sign(self.verifier.issue(self.kid,"session"),WINDOW)
    def test_cng_blob(self):
        blob=struct.pack("<II",0x31534345,32)+bytes.fromhex(self.device.public_key_hex)[1:]
        self.assertEqual(key_id(decode_public(blob)),self.kid)
        for invalid in (blob[:-1],b"\x00"*72,blob[:8]+b"\x00"*64):
            with self.assertRaises(TPMError):
                decode_public(invalid)
    def test_legacy_ed25519(self):
        key=ed25519.Ed25519PrivateKey.generate()
        kid=self.verifier.enroll(public_bytes(key.public_key()))
        e=sign(key,self.verifier.issue(kid,"legacy"),WINDOW)
        self.assertTrue(self.verifier.verify(e,session_id="legacy",expected_key_id=kid)[0])
    def test_no_nonwindows_fallback(self):
        if sys.platform=="win32":
            self.skipTest("Non-Windows behavior")
        with self.assertRaises(TPMError):
            CNG()
    def test_http_enrollment_and_participant(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=Store(Path(tmp)/"db.sqlite")
            server=make_server(store,"a"*32,"b"*32,0)
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                origin=f"http://127.0.0.1:{server.server_port}"
                admin=PulseAPI(origin,"a"*32)
                with self.assertRaises(PulseError):
                    admin.enroll_key(self.device.public_key_hex)
                with self.assertRaises(PulseError):
                    admin.enroll_p256("04"+"00"*64)
                with self.assertRaises(PulseError):
                    PulseAPI(origin,"b"*32).enroll_p256(self.device.public_key_hex)
                kid=admin.enroll_p256(self.device.public_key_hex)
                self.assertEqual(kid,self.kid)
                admin.authorize_session("session",kid)
                token=admin.mint_participant("session",kid)["token"]
                client=ParticipantClient(origin,"session",self.device,token,allow_loopback_http=True)
                self.assertTrue(client.submit(WINDOW,consent=True)["valid"])
                admin.revoke_key(kid)
                with self.assertRaises(PulseError):
                    client.submit(WINDOW,consent=True)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(5)

    @unittest.skipUnless(sys.platform=="win32" and os.getenv("PULSE_TEST_PHYSICAL_TPM")=="1",
                         "Explicit opt-in on Windows TPM device required")
    def test_physical_tpm(self):
        name="Pulse-test-"+uuid.uuid4().hex
        device=TPMDeviceKey.generate(name)
        try:
            reopened=TPMDeviceKey(name)
            self.assertEqual(reopened.key_id,device.key_id)
            kid=self.verifier.enroll(bytes.fromhex(reopened.public_key_hex))
            e=reopened.sign(self.verifier.issue(kid,"physical"),WINDOW)
            self.assertTrue(self.verifier.verify(e,session_id="physical",expected_key_id=kid)[0])
        finally:
            device.delete(device.key_id)
        with self.assertRaises(TPMError):
            TPMDeviceKey(name)


if __name__=="__main__":
    unittest.main()
