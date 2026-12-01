"""Private TPM proof authority transport. Loopback server; HTTPS client."""
import argparse
import getpass
import http.client
import json
import re
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from cryptography.hazmat.primitives import serialization
from pulse.remote_attestation import AttestationAuthority
from pulse.session_attestation import _canonical, _session
from pulse.tpm_authority import CertifyAuthority, TrustEntry, ProofError, qualifying_data
from pulse.verification_api import strict_json, Rejected, token

MAX_BODY=8192
ROUTE="/v1/certify"


def make_server(authority,port=8091):
    class Handler(BaseHTTPRequestHandler):
        protocol_version="HTTP/1.0"

        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self,*args):
            pass

        def reply(self,status,value):
            raw=_canonical(value)
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection=True

        def do_POST(self):
            try:
                if self.path!=ROUTE:
                    self.reply(404,{"error":"unknown_endpoint"})
                    return
                auth=self.headers.get_all("Authorization") or []
                if len(auth)!=1 or not auth[0].startswith("Bearer ") or not token(auth[0][7:]):
                    self.reply(401,{"error":"unauthorized"})
                    return
                lengths=self.headers.get_all("Content-Length") or []
                if (self.headers.get_all("Transfer-Encoding") or
                    self.headers.get_content_type()!="application/json" or
                    len(lengths)!=1 or not re.fullmatch(r"[0-9]{1,8}",lengths[0])):
                    raise ProofError("Invalid framing")
                length=int(lengths[0])
                if not 0<length<=MAX_BODY:
                    raise ProofError("Invalid size")
                raw=self.rfile.read(length)
                if len(raw)!=length:
                    raise ProofError("Incomplete body")
                data=strict_json(raw)
                if not isinstance(data,dict) or set(data)!={"challenge","proof"}:
                    raise ProofError("Invalid request")
                result=authority.issue(data["challenge"],data["proof"],auth[0][7:])
            except (ValueError,TypeError,KeyError,Rejected,OverflowError,RecursionError):
                self.reply(403,{"error":"proof_rejected"})
                return
            except OSError:
                self.close_connection=True
                return
            self.reply(200,result)
    return HTTPServer(("127.0.0.1",port),Handler)


class AuthorityClient:
    """Callback for ParticipantClient.submit; collector runs locally with consent."""
    def __init__(self,origin,credential,authority_public_key,audience,collector,*,
                 allow_loopback_http=False,ca_file=None,clock=time.time):
        if not isinstance(origin,str) or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?",origin):
            raise ValueError("Use a fixed HTTP(S) origin")
        u=urlsplit(origin)
        if u.port==0 or not u.hostname or (u.scheme!="https" and
                not (allow_loopback_http is True and u.hostname=="127.0.0.1")):
            raise ValueError("Verified HTTPS required")
        if not token(credential) or not callable(collector):
            raise ValueError("Separate authority credential and proof collector required")
        self.origin,self.credential,self.collector,self.clock=u,credential,collector,clock
        self.verifier=AttestationAuthority(authority_public_key,audience)
        self.tls=ssl.create_default_context(cafile=ca_file) if u.scheme=="https" else None

    def __call__(self,challenge):
        extra=qualifying_data(challenge,self.verifier.audience)
        proof=self.collector(extra)
        raw=_canonical({"challenge":challenge,"proof":proof})
        if len(raw)>MAX_BODY:
            raise ProofError("Proof too large")
        u=self.origin
        conn=(http.client.HTTPSConnection(u.hostname,u.port,context=self.tls,timeout=5)
              if self.tls else http.client.HTTPConnection(u.hostname,u.port,timeout=5))
        try:
            conn.request("POST",ROUTE,raw,{"Content-Type":"application/json",
                         "Authorization":"Bearer "+self.credential,"Connection":"close"})
            response=conn.getresponse()
            body=response.read(MAX_BODY+1)
            if response.status!=200 or response.headers.get_content_type()!="application/json" or len(body)>MAX_BODY:
                raise ProofError("Authority rejected or unavailable")
            result=strict_json(body)
            if not self.verifier.verify(result,challenge,int(self.clock())):
                raise ProofError("Invalid authority result")
            return result
        except (OSError,http.client.HTTPException,Rejected):
            raise ProofError("Authority transport failed") from None
        finally:
            conn.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trust-registry",required=True)
    parser.add_argument("--signing-key",required=True,help="Encrypted authority Ed25519 PEM, not a device key")
    parser.add_argument("--audience",required=True)
    parser.add_argument("--port",type=int,default=8091)
    args=parser.parse_args()
    try:
        with Path(args.trust_registry).open("rb") as file:
            raw=file.read(1024*1024+1)
        if len(raw)>1024*1024:
            raise ValueError("Trust registry too large")
        entries=strict_json(raw)
        if not isinstance(entries,list):
            raise ValueError("Expected trust registry list")
        key=serialization.load_pem_private_key(Path(args.signing_key).read_bytes(),
                  getpass.getpass("Authority key passphrase: ").encode("utf-8"))
        authority=CertifyAuthority(key,args.audience,[TrustEntry(**entry) for entry in entries])
        with make_server(authority,args.port) as server:
            print("Private authority on loopback; do not expose directly.")
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (ValueError,TypeError,KeyError,OSError,Rejected):
        parser.exit(2,"Authority configuration or startup rejected.\n")


if __name__=="__main__":
    main()
