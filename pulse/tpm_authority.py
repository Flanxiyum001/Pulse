"""Narrow TPM2_Certify relying-party authority (P-256/SHA-256).

An operator must independently validate EK provenance and credential activation
and pin a restricted TPM attestation key before using this service. There is
no trust-on-first-use, EK enrollment protocol, or self-attestation fallback.
"""
import hashlib
import hmac
import struct
import time
from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import _canonical, _check_challenge, _hex, _session, key_id, parse_public, verify_signature
from pulse.remote_attestation import DOMAIN

ECC, SHA256, NULL, ECDSA = 0x0023, 0x000b, 0x0010, 0x0018
CERTIFY = 0x8017
MAGIC = 0xff544347
REQUIRED = 0x00040032  # sign, sensitiveDataOrigin, fixedParent, fixedTPM
ALLOWED = REQUIRED | 0x000004c0  # userWithAuth, adminWithPolicy, noDA
QUALIFY_DOMAIN = b"Pulse/tpm-certify/v1\x00"


class ProofError(ValueError):
    pass


class Reader:
    def __init__(self, raw):
        if not isinstance(raw, bytes) or len(raw) > 4096:
            raise ProofError("Invalid TPM structure length")
        self.raw, self.pos = raw, 0

    def take(self, n):
        if self.pos+n > len(self.raw):
            raise ProofError("Truncated TPM structure")
        result = self.raw[self.pos:self.pos+n]
        self.pos += n
        return result

    def u16(self):
        return int.from_bytes(self.take(2),"big")

    def u32(self):
        return int.from_bytes(self.take(4),"big")

    def sized(self, maximum):
        n = self.u16()
        if n > maximum:
            raise ProofError("Oversized TPM field")
        return self.take(n)

    def end(self):
        if self.pos != len(self.raw):
            raise ProofError("Trailing TPM bytes")


def qualifying_data(challenge, audience):
    _check_challenge(challenge)
    if not _session(audience):
        raise ProofError("Invalid audience")
    return hashlib.sha256(QUALIFY_DOMAIN + _canonical({"audience":audience,"challenge":challenge})).digest()


def public_area(raw):
    """Parse exactly a supported unrestricted TPMT_PUBLIC signing profile."""
    r = Reader(raw)
    if r.u16() != ECC or r.u16() != SHA256:
        raise ProofError("Unsupported TPM key algorithm")
    attributes = r.u32()
    if attributes & REQUIRED != REQUIRED or attributes & ~ALLOWED:
        raise ProofError("Unsupported key attributes")
    policy = r.sized(32)
    if len(policy) not in (0,32):
        raise ProofError("Unsupported policy digest")
    if r.u16() != NULL:
        raise ProofError("Unsupported symmetric parameters")
    scheme = r.u16()
    if scheme not in (NULL,ECDSA) or (scheme == ECDSA and r.u16() != SHA256):
        raise ProofError("Unsupported signing scheme")
    if r.u16() != 3 or r.u16() != NULL:
        raise ProofError("Unsupported curve or KDF")
    x,y = r.sized(32),r.sized(32)
    r.end()
    if len(x) != 32 or len(y) != 32:
        raise ProofError("Unsupported coordinate width")
    try:
        key = parse_public(b"\x04"+x+y)
    except ValueError:
        raise ProofError("Invalid P-256 point") from None
    return key, struct.pack(">H",SHA256)+hashlib.sha256(raw).digest()


def certify_info(raw):
    r = Reader(raw)
    if r.u32() != MAGIC or r.u16() != CERTIFY:
        raise ProofError("Expected TPMS_ATTEST certify")
    signer = r.sized(68)
    extra = r.sized(64)
    r.take(8+4+4)  # clock, resetCount, restartCount; not wall-clock evidence
    if r.take(1) != b"\x01":
        raise ProofError("Unsafe TPM clock")
    r.take(8)  # firmwareVersion: not a firmware approval claim
    name, qualified_name = r.sized(68), r.sized(68)
    r.end()
    if len(name)!=34 or len(qualified_name)!=34 or qualified_name[:2]!=b"\x00\x0b":
        raise ProofError("Unsupported object name")
    return signer, extra, name


def signature_bytes(raw):
    r = Reader(raw)
    if r.u16()!=ECDSA or r.u16()!=SHA256:
        raise ProofError("Unsupported AK signature")
    a,b=r.sized(32),r.sized(32)
    r.end()
    if not a or not b:
        raise ProofError("Empty signature component")
    return a.rjust(32,b"\0")+b.rjust(32,b"\0")


def decode_hex(value, maximum):
    if not isinstance(value,str) or not 0<len(value)<=maximum*2 or len(value)%2 or not _hex(value,len(value)):
        raise ProofError("Invalid proof encoding")
    return bytes.fromhex(value)


@dataclass(frozen=True)
class TrustEntry:
    ak_public: str
    ak_qualified_name: str
    device_key_id: str
    expires_at: int
    token_sha256: str

    def __post_init__(self):
        if (not _hex(self.ak_public,130) or not self.ak_public.startswith("04")
                or not _hex(self.ak_qualified_name,68) or not self.ak_qualified_name.startswith("000b")
                or not _hex(self.device_key_id,64) or not _hex(self.token_sha256,64)
                or type(self.expires_at) is not int or self.expires_at<=0):
            raise ProofError("Invalid independently enrolled AK record")
        parse_public(bytes.fromhex(self.ak_public))


class CertifyAuthority:
    def __init__(self, signing_key, audience, entries, *, clock=time.time):
        if not isinstance(signing_key,Ed25519PrivateKey) or not _session(audience):
            raise ProofError("Invalid authority configuration")
        self.key,self.audience,self.clock=signing_key,audience,clock
        self.entries={}
        for entry in entries:
            if not isinstance(entry,TrustEntry) or entry.device_key_id in self.entries:
                raise ProofError("Duplicate or invalid trust record")
            self.entries[entry.device_key_id]=entry
        if not self.entries or len(self.entries)>1000:
            raise ProofError("Explicit bounded trust registry required")

    def issue(self, challenge, proof, credential):
        _check_challenge(challenge)
        now=int(self.clock())
        if not challenge["issued_at"]<=now<challenge["expires_at"]:
            raise ProofError("Expired or premature challenge")
        entry=self.entries.get(challenge["key_id"])
        from pulse.verification_api import token
        if (entry is None or now>=entry.expires_at or not token(credential) or
                not hmac.compare_digest(entry.token_sha256,hashlib.sha256(credential.encode("ascii")).hexdigest())):
            raise ProofError("Untrusted or unauthorized device")
        if not isinstance(proof,dict) or set(proof)!={"public","attest","signature"}:
            raise ProofError("Invalid proof fields")
        public=decode_hex(proof["public"],1024)
        attest=decode_hex(proof["attest"],1024)
        signature=signature_bytes(decode_hex(proof["signature"],256))
        device,name=public_area(public)
        signer,extra,certified_name=certify_info(attest)
        if (key_id(device)!=entry.device_key_id or signer!=bytes.fromhex(entry.ak_qualified_name)
                or extra!=qualifying_data(challenge,self.audience) or certified_name!=name):
            raise ProofError("TPM certification binding mismatch")
        try:
            verify_signature(parse_public(bytes.fromhex(entry.ak_public)),signature,attest)
        except InvalidSignature:
            raise ProofError("Invalid attestation key signature") from None
        now=int(self.clock())
        expires=min(challenge["expires_at"],entry.expires_at,now+15)
        if not challenge["issued_at"]<=now<expires:
            raise ProofError("Proof expired")
        claims={"version":1,"audience":self.audience,"key_id":entry.device_key_id,
                "challenge_sha256":hashlib.sha256(_canonical(challenge)).hexdigest(),
                "issued_at":now,"expires_at":expires,"result":"tpm_key_verified"}
        return {"claims":claims,"signature":self.key.sign(DOMAIN+_canonical(claims)).hex()}
