"""Windows CNG Platform Crypto Provider signing, without software fallback.

The provider must report hardware implementation and a non-exportable signing
policy. This local check is not remote TPM key attestation.
"""
import ctypes as C
import hashlib
import re
import struct
import sys
from contextlib import contextmanager

from cryptography.exceptions import InvalidSignature
from pulse.session_attestation import key_id, parse_public, public_bytes

PROVIDER = "Microsoft Platform Crypto Provider"
SILENT = 0x40
HANDLE = C.c_size_t
DWORD = C.c_uint32
PTR = C.c_void_p


class TPMError(RuntimeError):
    pass


def _name(name):
    if not isinstance(name,str) or not re.fullmatch(r"Pulse-[A-Za-z0-9_-]{1,64}",name):
        raise ValueError("Use a unique Pulse-prefixed key name (Pulse-example)")
    return name


def _check(status, operation):
    if status:
        raise TPMError(f"{operation} failed (0x{status & 0xffffffff:08x})")


def decode_public(blob):
    if len(blob) != 72 or struct.unpack("<II",blob[:8]) != (0x31534345,32):
        raise TPMError("Unexpected P-256 CNG public blob")
    try:
        return parse_public(b"\x04"+blob[8:])
    except ValueError:
        raise TPMError("Invalid P-256 public point") from None


class CNG:
    def __init__(self):
        if sys.platform != "win32":
            raise TPMError("Windows Platform Crypto Provider required")
        lib = C.WinDLL("ncrypt.dll")
        specs = {
            "NCryptOpenStorageProvider":[C.POINTER(HANDLE),C.c_wchar_p,DWORD],
            "NCryptCreatePersistedKey":[HANDLE,C.POINTER(HANDLE),C.c_wchar_p,C.c_wchar_p,DWORD,DWORD],
            "NCryptOpenKey":[HANDLE,C.POINTER(HANDLE),C.c_wchar_p,DWORD,DWORD],
            "NCryptGetProperty":[HANDLE,C.c_wchar_p,PTR,DWORD,C.POINTER(DWORD),DWORD],
            "NCryptSetProperty":[HANDLE,C.c_wchar_p,PTR,DWORD,DWORD],
            "NCryptFinalizeKey":[HANDLE,DWORD],
            "NCryptExportKey":[HANDLE,HANDLE,C.c_wchar_p,PTR,PTR,DWORD,C.POINTER(DWORD),DWORD],
            "NCryptSignHash":[HANDLE,PTR,PTR,DWORD,PTR,DWORD,C.POINTER(DWORD),DWORD],
            "NCryptDeleteKey":[HANDLE,DWORD],
            "NCryptFreeObject":[HANDLE],
        }
        for name,args in specs.items():
            fn=getattr(lib,name)
            fn.argtypes=args
            fn.restype=C.c_int32
            setattr(self,name,fn)

    def call(self,name,*args):
        _check(getattr(self,name)(*args),name)

    def property(self,handle,name):
        value,used=DWORD(),DWORD()
        self.call("NCryptGetProperty",handle,name,C.byref(value),4,C.byref(used),0)
        if used.value != 4:
            raise TPMError("Unexpected property size")
        return value.value

    def set_property(self,handle,name,value):
        v=DWORD(value)
        self.call("NCryptSetProperty",handle,name,C.byref(v),4,0)

    @contextmanager
    def provider(self):
        handle=HANDLE()
        self.call("NCryptOpenStorageProvider",C.byref(handle),PROVIDER,0)
        try:
            if not self.property(handle,"Impl Type") & 1:
                raise TPMError("Provider does not report hardware implementation")
            yield handle
        finally:
            self.call("NCryptFreeObject",handle)

    def validate(self,key):
        if self.property(key,"Export Policy") != 0:
            raise TPMError("Key permits private export")
        if self.property(key,"Key Usage") != 2:
            raise TPMError("Key is not restricted to signing")
        return self.public(key)

    def public(self,key):
        size=DWORD()
        self.call("NCryptExportKey",key,0,"ECCPUBLICBLOB",None,None,0,C.byref(size),0)
        if size.value != 72:
            raise TPMError("Unexpected public blob size")
        buf=C.create_string_buffer(size.value)
        self.call("NCryptExportKey",key,0,"ECCPUBLICBLOB",None,buf,len(buf),C.byref(size),0)
        return decode_public(buf.raw[:size.value])

    def create(self,name):
        with self.provider() as provider:
            key=HANDLE()
            # No overwrite or machine-wide key flags.
            self.call("NCryptCreatePersistedKey",provider,C.byref(key),"ECDSA_P256",_name(name),0,0)
            try:
                self.set_property(key,"Export Policy",0)
                self.set_property(key,"Key Usage",2)
                self.call("NCryptFinalizeKey",key,SILENT)
                return self.validate(key)
            except BaseException:
                # Only attempt deletion of the key created by this call.
                if self.NCryptDeleteKey(key,SILENT)==0:
                    key=HANDLE()
                raise
            finally:
                if key.value:
                    self.call("NCryptFreeObject",key)

    @contextmanager
    def open(self,name):
        with self.provider() as provider:
            key=HANDLE()
            self.call("NCryptOpenKey",provider,C.byref(key),_name(name),0,SILENT)
            try:
                yield key
            finally:
                if key.value:
                    self.call("NCryptFreeObject",key)

    def sign(self,key,message):
        hashed=C.create_string_buffer(hashlib.sha256(message).digest())
        size=DWORD()
        self.call("NCryptSignHash",key,None,hashed,32,None,0,C.byref(size),SILENT)
        if size.value != 64:
            raise TPMError("Unexpected P-256 signature size")
        buf=C.create_string_buffer(64)
        self.call("NCryptSignHash",key,None,hashed,32,buf,64,C.byref(size),SILENT)
        if size.value != 64:
            raise TPMError("Unexpected signature length")
        return buf.raw


class TPMDeviceKey:
    """Named current-user CNG key, implementing the Pulse device signing API."""
    def __init__(self,name,*,backend=None):
        self.name=_name(name)
        self._backend=backend if backend is not None else CNG()
        with self._backend.open(self.name) as key:
            self._public=self._backend.validate(key)

    @classmethod
    def generate(cls,name):
        backend=CNG()
        expected=backend.create(_name(name))
        obj=cls(name,backend=backend)
        if obj.public_key_hex != public_bytes(expected).hex():
            raise TPMError("Key changed during creation")
        return obj

    @property
    def public_key_hex(self):
        return public_bytes(self._public).hex()

    @property
    def key_id(self):
        return key_id(self._public)

    def public_key(self):
        return self._public

    def sign(self,challenge,window):
        # Reopen and verify identity each time; handle is never persisted.
        from pulse.session_attestation import _message, normalize_window, verify_signature
        c,w=dict(challenge),normalize_window(window)
        message=_message(c,w)
        if c["key_id"] != self.key_id:
            raise ValueError("Challenge key mismatch")
        with self._backend.open(self.name) as key:
            if key_id(self._backend.validate(key)) != self.key_id:
                raise TPMError("Named key changed")
            signature=self._backend.sign(key,message)
        try:
            verify_signature(self._public,signature,message)
        except InvalidSignature:
            raise TPMError("Provider returned an invalid signature") from None
        return {"challenge":c,"window":w,"signature":signature.hex()}

    def delete(self,expected_key_id):
        if expected_key_id != self.key_id:
            raise ValueError("Explicit matching key ID required")
        with self._backend.open(self.name) as key:
            if key_id(self._backend.validate(key)) != expected_key_id:
                raise TPMError("Named key changed")
            self._backend.call("NCryptDeleteKey",key,SILENT)
            key.value=0  # NCryptDeleteKey already freed handle
