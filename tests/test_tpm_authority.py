import hashlib
import struct
import threading
import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec,ed25519,utils
from pulse.session_attestation import key_id,public_bytes
from pulse.remote_attestation import AttestationAuthority
from pulse.tpm_authority import CertifyAuthority,TrustEntry,ProofError,qualifying_data,REQUIRED
from pulse.authority_service import AuthorityClient,make_server

def b2(raw):
    return struct.pack(">H",len(raw))+raw


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        # Synthetic structures and software AK, exclusively a test fixture.
        self.device=ec.generate_private_key(ec.SECP256R1())
        self.ak=ec.generate_private_key(ec.SECP256R1())
        self.issuer=ed25519.Ed25519PrivateKey.generate()
        self.qualified=b"\x00\x0b"+b"a"*32
        self.kid=key_id(self.device.public_key())
        self.token="s"*32
        self.now=1000
        self.entry=TrustEntry(public_bytes(self.ak.public_key()).hex(),self.qualified.hex(),
                              self.kid,1100,hashlib.sha256(self.token.encode()).hexdigest())
        self.authority=CertifyAuthority(self.issuer,"stage",[self.entry],clock=lambda:self.now)
        self.challenge={"version":2,"key_id":self.kid,"session_id":"demo","nonce":"a"*64,
                        "issued_at":1000,"expires_at":1030}
        self.pinned=AttestationAuthority(public_bytes(self.issuer.public_key()).hex(),"stage")

    def proof(self,*,attributes=REQUIRED|0x40,extra=None,signer=None,device=None,ak=None,magic=0xff544347,
              safe=1,tail=b"",name=None):
        point=public_bytes((device or self.device).public_key())[1:]
        public=(struct.pack(">HHI",0x23,0xb,attributes)+b2(b"")+
                struct.pack(">HHHHH",0x10,0x18,0xb,3,0x10)+b2(point[:32])+b2(point[32:]))
        expected=b"\x00\x0b"+hashlib.sha256(public).digest()
        attest=(struct.pack(">IH",magic,0x8017)+b2(signer if signer is not None else self.qualified)+
                b2(extra if extra is not None else qualifying_data(self.challenge,"stage"))+
                struct.pack(">QIIBQ",0,0,0,safe,0)+b2(name if name is not None else expected)+b2(expected)+tail)
        r,s=utils.decode_dss_signature((ak or self.ak).sign(attest,ec.ECDSA(hashes.SHA256())))
        sig=struct.pack(">HH",0x18,0xb)+b2(r.to_bytes(32,"big"))+b2(s.to_bytes(32,"big"))
        return {"public":public.hex(),"attest":attest.hex(),"signature":sig.hex()}

    def test_valid_certify(self):
        result=self.authority.issue(self.challenge,self.proof(),self.token)
        self.assertTrue(self.pinned.verify(result,self.challenge,self.now))
        self.assertEqual(result["claims"]["expires_at"],1015)

    def test_bad_key_attributes(self):
        for attrs in (REQUIRED & ~2,REQUIRED & ~16,REQUIRED & ~32,REQUIRED|0x20000,REQUIRED|0x10000):
            with self.assertRaises(ProofError):
                self.authority.issue(self.challenge,self.proof(attributes=attrs),self.token)

    def test_bindings_and_ak_signature(self):
        for kwargs in ({"extra":b"x"*32},{"signer":b"x"*34},{"name":b"x"*34},
                       {"device":ec.generate_private_key(ec.SECP256R1())},
                       {"ak":ec.generate_private_key(ec.SECP256R1())},{"magic":0},{"safe":0},{"tail":b"x"}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ProofError):
                self.authority.issue(self.challenge,self.proof(**kwargs),self.token)

    def test_new_challenge_rejects_old_proof(self):
        with self.assertRaises(ProofError):
            self.authority.issue(dict(self.challenge,nonce="b"*64),self.proof(),self.token)

    def test_wrong_token_or_expiry(self):
        p=self.proof()
        with self.assertRaises(ProofError):
            self.authority.issue(self.challenge,p,"t"*32)
        self.now=1030
        with self.assertRaises(ProofError):
            self.authority.issue(self.challenge,p,self.token)

    def test_untrusted_or_removed_ak(self):
        self.authority.entries.clear()
        with self.assertRaises(ProofError):
            self.authority.issue(self.challenge,self.proof(),self.token)

    def test_malformed_proofs(self):
        p=self.proof()
        for field in p:
            for value in ("",p[field][:-2],p[field]+"00","z"*32):
                with self.assertRaises(ProofError):
                    self.authority.issue(self.challenge,dict(p,**{field:value}),self.token)

    def test_loopback_transport_and_no_fallback(self):
        server=make_server(self.authority,0)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            origin=f"http://127.0.0.1:{server.server_port}"
            pin=public_bytes(self.issuer.public_key()).hex()
            with self.assertRaises(ValueError):
                AuthorityClient(origin,self.token,pin,"stage",self.proof)
            client=AuthorityClient(origin,self.token,pin,"stage",lambda extra:self.proof(extra=extra),
                                   allow_loopback_http=True,clock=lambda:self.now)
            self.assertTrue(self.pinned.verify(client(self.challenge),self.challenge,self.now))
            wrong=AuthorityClient(origin,"t"*32,pin,"stage",lambda extra:self.proof(extra=extra),
                                   allow_loopback_http=True,clock=lambda:self.now)
            with self.assertRaises(ProofError):
                wrong(self.challenge)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)


if __name__=="__main__":
    unittest.main()
