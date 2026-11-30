import tempfile
import threading
import unittest
from pathlib import Path

from pulse import dataset as ds
from pulse.model import HybridScorer, train
from pulse.recorder import RawInputSession, WindowAggregator
from pulse.sdk import DeviceKey, LiveCapture, PulseAPI, PulseError
from pulse.session_attestation import normalize_window
from pulse.verification_api import Store, make_server
from tests.test_dataset_eval import fake_human_session

ADMIN, SERVICE = "a" * 32, "s" * 32


class EndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        data = Path(cls.tmp.name) / "data"
        for i in range(1, 5):
            fake_human_session(data, f"P0{i}", seed=i)
        for kind in ds.SYNTH_KINDS:
            ds.write_synthetic(data, kind, seconds=20, seed=1)
        cls.windows = ds.load_dataset(data)
        cls.scorer = HybridScorer(train(cls.windows, epochs=40))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        store = Store(Path(self.tmp.name) / f"{self.id()}.db")
        self.server = make_server(store, ADMIN, SERVICE, 0, scorer=self.scorer)
        url = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.admin, self.service = PulseAPI(url, ADMIN), PulseAPI(url, SERVICE)
        self.device = DeviceKey.generate()
        self.kid = self.admin.enroll_key(self.device.public_key_hex)
        self.assertEqual(self.kid, self.device.key_id)
        self.admin.authorize_session("match-1", self.kid)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def round_trip(self, window):
        challenge = self.service.challenge("match-1", self.kid)
        return self.service.verify("match-1", self.kid, self.device.sign(challenge, window))

    def window(self, pred, accept):
        """A window the model scores on the given side of 0.5 (after signing
        normalization), so the test checks plumbing, not model accuracy."""
        for w in self.windows:
            score = self.scorer(normalize_window(w.summary))
            if pred(w) and score is not None and (score > 0.5) == accept:
                return w.summary
        self.skipTest("no suitable fixture window")

    def test_server_scores_match_local_model(self):
        human = self.round_trip(self.window(lambda w: w.meta.label == "human", True))
        self.assertTrue(human["valid"])
        self.assertEqual(human["assessment"]["result"], "consistent_with_live_input")
        macro = self.round_trip(self.window(lambda w: w.meta.condition == "macro", False))
        self.assertEqual(macro["assessment"]["result"], "needs_review")
        self.assertEqual(macro["assessment"]["score_bps"], 0)  # hard regularity rule

    def test_client_cannot_upgrade_its_evidence(self):
        challenge = self.service.challenge("match-1", self.kid)
        env = self.device.sign(challenge, self.window(
            lambda w: w.meta.condition == "macro", False))
        env["window"] = self.device.sign(challenge, self.window(
            lambda w: w.meta.label == "human", True))["window"]
        result = self.service.verify("match-1", self.kid, env)
        self.assertEqual((result["valid"], result["reason"]), (False, "bad_signature"))

    def test_service_token_cannot_enroll(self):
        with self.assertRaises(PulseError) as e:
            self.service.enroll_key(DeviceKey.generate().public_key_hex)
        self.assertEqual(e.exception.status, 401)

    def test_revoked_key(self):
        self.admin.revoke_key(self.kid)
        with self.assertRaises(PulseError) as e:
            self.service.challenge("match-1", self.kid)
        self.assertEqual(e.exception.status, 403)


class DeviceKeyTest(unittest.TestCase):
    def test_save_load(self):
        with tempfile.TemporaryDirectory() as d:
            key = DeviceKey.generate()
            key.save(Path(d) / "k.pem", "correct horse battery")
            self.assertEqual(DeviceKey.load(Path(d) / "k.pem", "correct horse battery").key_id,
                             key.key_id)
            with self.assertRaises(ValueError):
                key.save(Path(d) / "k2.pem", "short")

    def test_api_requires_https_for_remote(self):
        with self.assertRaises(ValueError):
            PulseAPI("http://pulse.example.com", SERVICE)

    def test_unreachable(self):
        with self.assertRaises(PulseError):
            PulseAPI("http://127.0.0.1:9", SERVICE, timeout_s=1).challenge("s", "a" * 64)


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
