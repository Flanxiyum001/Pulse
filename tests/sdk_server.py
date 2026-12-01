"""Disposable local Python API fixture for Node interoperability tests."""
import json
import os
import ssl
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import public_bytes
from pulse.verification_api import Store, make_server

def main():
    vector = json.loads((Path(__file__).parent/"fixtures/attestation-v1.json").read_text())
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vector["seed_hex"]))
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp)/"db.sqlite", approved_policies={"a"*64})
        kid = store.enroll(public_bytes(key.public_key()).hex())
        store.authorize("sdk-vector",kid)
        credential = store.mint_pilot("sdk-vector",kid)["token"]
        with make_server(store,"a"*32,"b"*32,0) as server:
            tls = bool(os.getenv("SDK_CERT") and os.getenv("SDK_KEY"))
            if tls:
                context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(os.environ["SDK_CERT"],os.environ["SDK_KEY"])
                server.socket=context.wrap_socket(server.socket,server_side=True)
            print(json.dumps({"origin":f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}",
                              "credential":credential}),flush=True)
            server.serve_forever()

if __name__ == "__main__":
    main()
