import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from pulse.attestation import create_attestation
from pulse.recorder import RawInputSession, WindowAggregator
from pulse.sdk import LiveCapture, PulseClient, PulseError
from pulse.server import PulseService, assess, make_server

TOKEN = "t" * 32


def window_summary():
    agg = WindowAggregator(lambda: 0.0)
    return agg.flush()


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.devices = Path(self.tmp.name) / "devices.json"
        self.service = PulseService(TOKEN, scorer=lambda s: 0.9,
                                    devices_path=self.devices)
        self.server = make_server(self.service, port=0)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def request(self, method, path, body=None, token=None):
        req = urllib.request.Request(self.url + path, method=method,
                                     data=json.dumps(body or {}).encode())
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def enroll(self):
        code, dev = self.request("POST", "/v1/devices", token=TOKEN)
        self.assertEqual(code, 201)
        return dev

    def test_health(self):
        code, body = self.request("GET", "/v1/health")
        self.assertEqual((code, body["status"], body["model_loaded"]), (200, "ok", True))

    def test_enroll_requires_admin(self):
        self.assertEqual(self.request("POST", "/v1/devices")[0], 401)
        self.assertEqual(self.request("POST", "/v1/devices", token="wrong" * 8)[0], 401)

    def test_end_to_end_with_sdk_client(self):
        dev = self.enroll()
        client = PulseClient(self.url, dev["device_id"], dev["key"])
        result = client.verify_window(window_summary(), session_id="match-1")
        self.assertTrue(result["valid"])
        self.assertEqual(result["assessment"]["result"], "consistent_with_live_input")

    def test_replay_and_tamper_rejected(self):
        dev = self.enroll()
        _, n = self.request("POST", "/v1/nonce", {"session_id": "s1"})
        att = create_attestation(dev["device_id"], bytes.fromhex(dev["key"]), "s1",
                                 window_summary(), n["nonce"])
        self.assertTrue(self.request("POST", "/v1/verify", att)[1]["valid"])
        replay = self.request("POST", "/v1/verify", att)[1]
        self.assertEqual((replay["valid"], replay["reason"]),
                         (False, "unknown_or_used_nonce"))
        _, n = self.request("POST", "/v1/nonce", {"session_id": "s1"})
        att = create_attestation(dev["device_id"], bytes.fromhex(dev["key"]), "s1",
                                 window_summary(), n["nonce"])
        att["payload"]["features"]["injected_count"] = 0
        att["payload"]["features"]["motion"]["event_count"] = 999
        bad = self.request("POST", "/v1/verify", att)[1]
        self.assertEqual(bad["reason"], "bad_signature")
        self.assertIsNone(bad["assessment"])

    def test_revoked_device_rejected(self):
        dev = self.enroll()
        self.assertTrue(self.request("DELETE", f"/v1/devices/{dev['device_id']}",
                                     token=TOKEN)[1]["revoked"])
        client = PulseClient(self.url, dev["device_id"], dev["key"])
        self.assertEqual(client.verify_window(window_summary(), "s1")["reason"],
                         "unknown_device")

    def test_devices_persist_across_restart(self):
        dev = self.enroll()
        again = PulseService(TOKEN, devices_path=self.devices)
        _, n = None, again.nonce("s1")
        att = create_attestation(dev["device_id"], bytes.fromhex(dev["key"]), "s1",
                                 window_summary(), n["nonce"])
        self.assertTrue(again.verify(att)["valid"])

    def test_bad_input(self):
        self.assertEqual(self.request("POST", "/v1/nonce", {"session_id": "../x"})[0], 400)
        self.assertEqual(self.request("POST", "/v1/verify", {})[1]["reason"], "malformed")
        self.assertEqual(self.request("GET", "/nope")[0], 404)

    def test_client_reports_unreachable_server(self):
        client = PulseClient("http://127.0.0.1:9", "d", "00" * 32, timeout_s=1)
        with self.assertRaises(PulseError):
            client.verify_window(window_summary(), "s1")


class AssessTest(unittest.TestCase):
    def test_results(self):
        self.assertEqual(assess({}, None, 0.5)["result"], "not_scored")
        self.assertEqual(assess({}, lambda s: None, 0.5)["result"], "insufficient_input")
        self.assertEqual(assess({}, lambda s: 0.2, 0.5)["result"], "needs_review")

    def test_short_admin_token_refused(self):
        with self.assertRaises(ValueError):
            PulseService("short")

    def test_client_refuses_plain_http_remote(self):
        with self.assertRaises(ValueError):
            PulseClient("http://pulse.example.com", "d", "00" * 32)


class LiveCaptureTest(unittest.TestCase):
    def test_windows_from_fake_backend(self):
        stop = threading.Event()

        def backend(agg, ready, handle):
            handle.append(1)
            ready.set()
            agg.on_mouse(1, 1)
            stop.wait(2)

        session = RawInputSession(WindowAggregator(lambda: 0.0), backend)
        with LiveCapture(window_s=0.01, session=session) as cap:
            self.assertIn("motion", cap.next_window())
            stop.set()
        self.assertFalse(cap.running)


if __name__ == "__main__":
    unittest.main()
