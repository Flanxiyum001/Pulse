"""Docker staging smoke check. Run after compose up; synthetic claims only."""
import http.client
import json
import ssl
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import public_bytes, sign

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", str(ROOT/"deploy/compose.yml")]
key = Ed25519PrivateKey.generate()
pub = public_bytes(key.public_key()).hex()
# Operator credential stays inside the private API container. No secret is logged.
program = """
import json,sys
from pulse.gateway import load_secret
from pulse.pilot_client import provision
from pulse.session_attestation import key_id
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
raw=sys.argv[1]
r=provision(8080,'smoke-session',raw,load_secret('PULSE_ADMIN_TOKEN_FILE'))
print(json.dumps({'token':r['token'],'key_id':key_id(Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw)))}))
"""
result = json.loads(subprocess.check_output(COMPOSE+["exec","-T","api","python","-c",program,pub],
                                           text=True, cwd=ROOT))
credential, kid = result["token"], result["key_id"]
ctx = {"session_id":"smoke-session","key_id":kid}
tls = ssl.create_default_context(cafile=str(ROOT/"deploy/tls/cert.pem"))

def post(path, body):
    conn = http.client.HTTPSConnection("127.0.0.1",8443,context=tls,timeout=10)
    try:
        conn.request("POST",path,json.dumps(body),{"Authorization":"Bearer "+credential,
                                                  "Content-Type":"application/json"})
        r=conn.getresponse()
        raw=r.read()
        return r.status, raw
    finally:
        conn.close()

assert post("/v1/keys",{})[0] == 404
assert post("/v1/challenges",ctx)[0] == 404
status, raw = post("/v1/pilot/challenges",ctx)
assert status == 201, status
challenge = json.loads(raw)
def verify(policy):
    envelope = sign(key, challenge, {"label":"uncertain","score_bps":None,
                                     "policy_sha256":policy})
    status, raw = post("/v1/pilot/verify",dict(ctx,envelope=envelope))
    assert status == 200, status
    return json.loads(raw)
assert verify("b"*64)["reason"] == "policy_not_approved"
assert verify("a"*64)["valid"] is True
assert verify("a"*64)["valid"] is False
statuses = [post("/v1/pilot/challenges",{})[0] for _ in range(15)]
assert 429 in statuses, statuses
print("TLS, route isolation, policy allowlist, replay and rate-limit smoke passed (synthetic).")
