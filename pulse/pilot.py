"""Consent-gated bounded v2 pilot on Windows (no unattended capture)."""
import argparse
import getpass
import sys
from pulse.sdk import DeviceKey, LiveCapture, ParticipantClient, PulseError


def run(client,capture,*,consent=False,windows=12):
    if consent is not True or type(windows) is not int or not 1 <= windows <= 120:
        raise ValueError("Consent and bounded window count required")
    try:
        capture.start()
        for _ in range(windows):
            result=client.submit(capture.next_window(),consent=True)
            if not result["valid"]:
                raise PulseError("Signed evidence rejected")
            print("Signed evidence accepted:",result["assessment"]["result"],flush=True)
    finally:
        capture.stop()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="command",required=True)
    keygen=sub.add_parser("keygen")
    keys=keygen.add_mutually_exclusive_group(required=True)
    keys.add_argument("--key")
    keys.add_argument("--tpm-name")
    delete=sub.add_parser("delete-tpm")
    delete.add_argument("--tpm-name",required=True)
    delete.add_argument("--key-id",required=True)
    pilot=sub.add_parser("run")
    keys=pilot.add_mutually_exclusive_group(required=True)
    keys.add_argument("--key")
    keys.add_argument("--tpm-name")
    pilot.add_argument("--session",required=True)
    pilot.add_argument("--origin",default="http://127.0.0.1:8080")
    pilot.add_argument("--ca-file")
    pilot.add_argument("--windows",type=int,default=12)
    args=parser.parse_args()
    from pulse.tpm import TPMDeviceKey, TPMError
    try:
        if args.command=="delete-tpm":
            if input("Revoke server key first. Type DELETE to permanently remove local key: ")!="DELETE":
                return
            TPMDeviceKey(args.tpm_name).delete(args.key_id)
            print("Local key deleted; server revocation is separate.")
            return
        if args.command=="keygen":
            if args.tpm_name:
                key=TPMDeviceKey.generate(args.tpm_name)
                print("P-256 public key:",key.public_key_hex)
                print("Key ID:",key.key_id)
                return
            password=getpass.getpass("New passphrase: ")
            if password!=getpass.getpass("Repeat passphrase: "):
                raise ValueError("Passphrases differ")
            key=DeviceKey.generate()
            key.save(args.key,password)
            print("Public key:",key.public_key_hex)
            return
        if sys.platform!="win32" or not 1<=args.windows<=120:
            raise ValueError("Windows and 1–120 windows required")
        print("Pulse observes desktop-wide mouse and key timing. Signed aggregate statistics will be sent to:")
        print(args.origin)
        print("No typed text or raw input history. Stop before sensitive activity. Ctrl+C stops capture.")
        if input("Type CONSENT to start: ")!="CONSENT":
            return
        key=(TPMDeviceKey(args.tpm_name) if args.tpm_name else
             DeviceKey.load(args.key,getpass.getpass("Key passphrase: ")))
        client=ParticipantClient(args.origin,args.session,key,getpass.getpass("Scoped token: "),
                                 ca_file=args.ca_file,allow_loopback_http=True)
        print("ACTIVE — Ctrl+C to stop",flush=True)
        try:
            run(client,LiveCapture(),consent=True,windows=args.windows)
        finally:
            print("STOPPED",flush=True)
    except KeyboardInterrupt:
        print("Stopped.")
    except (ValueError,TypeError,KeyError,OSError,PulseError,TPMError):
        parser.exit(2,"Pilot stopped: configuration, capture or verification failed.\n")


if __name__=="__main__":
    main()
