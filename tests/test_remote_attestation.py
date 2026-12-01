import hashlib
import tempfile
import unittest
from pathlib import Path
from contextlib import contextmanager
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from cryptography.hazmat.primitives import hashes
from pulse.remote_attestation import AttestationAuthority, DOMAIN
from pulse.session_attestation import _canonical,public_bytes,sign
from pulse.tpm import TPMDeviceKey
from pulse.verification_api import Store,dispatch

WINDOW={"window_s":5,"motion":{"event_count":0},"keys":{"keystroke_count":0},"injected_count":0}


class RemoteTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.issuer=ed25519.Ed25519PrivateKey.generate()
        self.authority=AttestationAuthority(public_bytes(self.issuer.public_key()).hex(),"staging")
        self.now=1000
        self.store=Store(Path(tmp.name)/"db.sqlite",clock=lambda:self.now,authority=self.authority)
        key=ec.generate_private_key(ec.SECP256R1())
        self.key=key
        class Backend:
            @contextmanager
            def open(self,name):
                yield key
            def validate(self,k):
                return k.public_key()
            def sign(self,k,m):
                r,s=utils.decode_dss_signature(k.sign(m,ec.ECDSA(hashes.SHA256())))
                return r.to_bytes(32,"big")+s.to_bytes(32,"big")
        self.device=TPMDeviceKey("Pulse-fixture",backend=Backend())
        self.kid=self.store.enroll(self.device.public_key_hex,p256=True)
        self.store.authorize("session",self.kid)
        self.token=self.store.mint_participant("session",self.kid)["token"]
        self.c=self.store.issue("session",self.kid,credential=self.token)
        self.e=self.device.sign(self.c,WINDOW)

    def assertion(self,**changes):
        # Synthetic issuer fixture, NOT a hardware attestation authority.
        claims={"version":1,"audience":"staging","challenge_sha256":hashlib.sha256(_canonical(self.c)).hexdigest(),
                "key_id":self.kid,"issued_at":1000,"expires_at":1020,"result":"tpm_key_verified"}
        claims.update(changes)
        return {"claims":claims,"signature":self.issuer.sign(DOMAIN+_canonical(claims)).hex()}

    def verify(self,assertion=None):
        return self.store.verify("session",self.kid,self.e,credential=self.token,assertion=assertion)

    def test_requires_authority_on_all_routes(self):
        ctx={"session_id":"session","key_id":self.kid,"envelope":self.e}
        for route in ("/v1/verify","/v1/participant/verify"):
            self.assertEqual(dispatch(self.store,route,ctx,credential=self.token)[1]["reason"],"device_attestation_required")
        self.assertTrue(self.verify(self.assertion())["valid"])
        self.assertFalse(self.verify(self.assertion())["valid"])

    def test_bindings_and_expiry(self):
        for changes in ({"audience":"other"},{"key_id":"a"*64},{"challenge_sha256":"b"*64},
                        {"issued_at":999},{"expires_at":1031},{"result":"unknown"},{"version":True}):
            self.assertFalse(self.verify(self.assertion(**changes))["valid"])
        self.now=1020
        self.assertFalse(self.verify(self.assertion())["valid"])

    def test_untrusted_signature_and_tamper(self):
        a=self.assertion()
        a["signature"]=ed25519.Ed25519PrivateKey.generate().sign(DOMAIN+_canonical(a["claims"])).hex()
        self.assertFalse(self.verify(a)["valid"])
        a=self.assertion()
        a["claims"]["expires_at"]=1021
        self.assertFalse(self.verify(a)["valid"])
        self.assertTrue(self.verify(self.assertion())["valid"])

    def test_attested_route(self):
        data={"session_id":"session","key_id":self.kid,"envelope":self.e,"assertion":self.assertion()}
        self.assertTrue(dispatch(self.store,"/v1/participant/attested-verify",data,credential=self.token)[1]["valid"])

    def test_attested_route_cannot_downgrade(self):
        data={"session_id":"session","key_id":self.kid,"envelope":self.e,"assertion":None}
        self.assertFalse(dispatch(self.store,"/v1/participant/attested-verify",data,credential=self.token)[1]["valid"])
        self.store.authority=None
        self.assertEqual(dispatch(self.store,"/v1/participant/attested-verify",data,credential=self.token)[1]["reason"],"authority_not_configured")

    def test_ed25519_not_hardware(self):
        key=ed25519.Ed25519PrivateKey.generate()
        kid=self.store.enroll(public_bytes(key.public_key()).hex())
        self.store.authorize("software",kid)
        c=self.store.issue("software",kid)
        e=sign(key,c,WINDOW)
        self.assertFalse(self.store.verify("software",kid,e,assertion=self.assertion())["valid"])

if __name__=="__main__":
    unittest.main()
