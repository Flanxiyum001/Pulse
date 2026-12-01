"""Scoped, loopback-only Ed25519 pilot client; no raw sensor data leaves capture."""
import argparse
import getpass
import hashlib
import http.client
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import behavioral_claim, key_id, public_bytes, sign, _session
from pulse.verification_api import token
from pulse.client import Client, SDKError

UNSCORED = hashlib.sha256(b"Pulse/pilot/no-model/v1").hexdigest()


class PilotError(RuntimeError):
    pass


def request_local(port, credential, path, body):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("POST", path, json.dumps(body, allow_nan=False).encode("ascii"),
                     {"Content-Type": "application/json", "Authorization": "Bearer "+credential})
        response = conn.getresponse()
        raw = response.read(8193)
        if response.status not in (200, 201) or len(raw) > 8192:
            raise PilotError(f"Verification service rejected request (HTTP {response.status})")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise PilotError("Invalid server response")
        return result
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise PilotError("Local verification unavailable or invalid response") from exc
    finally:
        conn.close()


def provision(port, session, public_key, admin, *, rotate=False):
    """Trusted operator only; mint a credential without exposing global tokens."""
    from pulse.session_attestation import _hex
    if type(port) is not int or not 1 <= port <= 65535 or not _session(session) or not _hex(public_key, 64) or not token(admin):
        raise ValueError("Invalid provisioning configuration")
    kid = hashlib.sha256(bytes.fromhex(public_key)).hexdigest()
    ctx = {"session_id": session, "key_id": kid}
    if not rotate:
        result = request_local(port, admin, "/v1/keys", {"public_key": public_key})
        if result.get("key_id") != kid:
            raise PilotError("Unexpected enrollment response")
        request_local(port, admin, "/v1/sessions", ctx)
    return request_local(port, admin, "/v1/pilot/credentials", ctx)


class PilotClient(Client):
    """Compatibility adapter for the pilot CLI; transport lives in Client."""

    def __init__(self, port, session, key, credential, *, origin=None, ca_file=None):
        super().__init__(origin or f"http://127.0.0.1:{port}", session, key, credential,
                         allow_loopback_http=origin is None, ca_file=ca_file)
        self.port, self.session, self.kid = port, session, self.key_id

    def post(self, path, body):
        return super()._post(path, body)

    def _post(self, path, body):
        return self.post(path, body)

    def submit(self, window, *, consent=False, scorer=None, threshold=0.5):
        if consent is not True:
            raise PilotError("Explicit consent required before sending")
        claim = ({"label":"uncertain", "score_bps":None, "policy_sha256":UNSCORED}
                 if scorer is None else behavioral_claim(scorer, window, threshold=threshold))
        try:
            result = self.submit_claim(claim, consent=True)
        except SDKError as exc:
            raise PilotError("Verification unavailable") from exc
        if result["valid"] is not True:
            raise PilotError("Signed claim not accepted")
        return result


def generate_key(path, password):
    if not password or len(password) < 12:
        raise ValueError("Use a passphrase of at least 12 characters")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(password.encode("utf-8")))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(pem)
    return public_bytes(key.public_key()).hex()


def read_key(path, password):
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password.encode("utf-8"))
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 key")
    return key


def run_capture(client, capture, *, consent=False, scorer=None, threshold=0.5, windows=12):
    if consent is not True or type(windows) is not int or not 1 <= windows <= 120:
        raise PilotError("Explicit consent and 1–120 windows required")
    try:
        capture.start()
        for _ in range(windows):
            window = capture.next_window()
            client.submit(window, consent=True, scorer=scorer, threshold=threshold)
            print("Signed claim accepted (experimental evidence only)", flush=True)
    finally:
        capture.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("keygen")
    gen.add_argument("--key", required=True)
    setup = sub.add_parser("provision", help="Trusted local operator: enroll and authorize a session")
    setup.add_argument("--public-key", required=True)
    setup.add_argument("--session", required=True)
    setup.add_argument("--port", type=int, default=8080)
    setup.add_argument("--rotate", action="store_true", help="Rotate token for an existing authorized session")
    run = sub.add_parser("run")
    run.add_argument("--key", required=True)
    run.add_argument("--session", required=True)
    run.add_argument("--port", type=int, default=8080)
    run.add_argument("--origin", help="Explicit HTTPS verification origin (default: local HTTP)")
    run.add_argument("--ca-file", help="Trusted private CA/certificate for staging HTTPS")
    run.add_argument("--model")
    run.add_argument("--threshold", type=float, default=0.5)
    run.add_argument("--windows", type=int, default=12)
    args = parser.parse_args()
    try:
        if args.command == "keygen":
            password = getpass.getpass("New key passphrase: ")
            if password != getpass.getpass("Repeat passphrase: "):
                raise ValueError("Passphrases do not match")
            print("Public key:", generate_key(args.key, password))
            return
        if args.command == "provision":
            result = provision(args.port, args.session, args.public_key,
                               getpass.getpass("Administrator token: "), rotate=args.rotate)
            print("Session:", args.session)
            print("Scoped token (share privately; expires after two hours):", result["token"])
            return
        if sys.platform != "win32":
            raise PilotError("Live capture requires Windows")
        if not 0 <= args.threshold <= 1 or not 1 <= args.windows <= 120:
            raise ValueError("Threshold or window count out of range")
        print("Pulse will observe desktop-wide mouse and key timing in five-second windows.")
        print("Only signed label, score and policy digest go to the configured service; the organizer stores latest label/time.")
        print("Verification destination:", args.origin or f"http://127.0.0.1:{args.port}")
        print("No typed text or raw input is sent. Stop before sensitive activity. Ctrl+C stops capture.")
        if input("Type CONSENT to start: ") != "CONSENT":
            print("Not started.")
            return
        credential = getpass.getpass("Session-scoped pilot token: ")
        key = read_key(args.key, getpass.getpass("Key passphrase: "))
        client = PilotClient(args.port, args.session, key, credential, origin=args.origin, ca_file=args.ca_file)
        scorer = None
        if args.model:
            from pulse.model import HybridScorer, load
            scorer = HybridScorer(load(args.model))
        from pulse.sdk import LiveCapture
        print("ACTIVE — Ctrl+C to stop", flush=True)
        try:
            run_capture(client, LiveCapture(window_s=5), consent=True, scorer=scorer,
                        threshold=args.threshold, windows=args.windows)
        finally:
            print("STOPPED — no capture", flush=True)
    except KeyboardInterrupt:
        print("Stopped.")
    except (PilotError, ValueError, OSError, TypeError, KeyError) as exc:
        parser.exit(2, "Pilot stopped: configuration, capture or verification failed.\n")


if __name__ == "__main__":
    main()
