import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock
from pulse.sdk import DeviceKey, PulseAPI, ParticipantClient, PulseError
from pulse.pilot import run
from pulse.verification_api import Store, make_server
from pulse import tournament

WINDOW={"window_s":5,"motion":{"event_count":0},"keys":{"keystroke_count":0},"injected_count":0}


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now=1000
        self.store=Store(Path(tmp.name)/"test.db",clock=lambda:self.now)
        server=make_server(self.store,"a"*32,"b"*32,0)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(thread.join,5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.origin=f"http://127.0.0.1:{server.server_port}"
        self.admin=PulseAPI(self.origin,"a"*32)
        self.device=DeviceKey.generate()
        self.kid=self.admin.enroll_key(self.device.public_key_hex)
        self.admin.authorize_session("test",self.kid)
        self.token=self.admin.mint_participant("test",self.kid)["token"]

    def client(self,token=None,session="test"):
        return ParticipantClient(self.origin,session,self.device,token or self.token,allow_loopback_http=True)

    def test_v2_roundtrip_and_dashboard(self):
        tournament.create(self.store,"cup")
        tournament.register(self.store,"cup","p01","test",consent=True)
        result=self.client().submit(WINDOW,consent=True)
        self.assertTrue(result["valid"])
        self.assertEqual(result["assessment"]["result"],"not_scored")
        self.assertEqual(tournament.roster(self.store,"cup")[0]["label"],"uncertain")

    def test_no_consent(self):
        c=self.client()
        c.api._post=Mock()
        with self.assertRaises(PulseError):
            c.submit(WINDOW)
        c.api._post.assert_not_called()

    def test_scoped_credentials(self):
        self.admin.authorize_session("other",self.kid)
        with self.assertRaises(PulseError):
            self.client(session="other").submit(WINDOW,consent=True)
        with self.assertRaises(PulseError):
            PulseAPI(self.origin,self.token).mint_participant("test",self.kid)
        with self.assertRaises(PulseError):
            PulseAPI(self.origin,self.token).challenge("test",self.kid)

    def test_rotate_and_expire(self):
        fresh=self.admin.mint_participant("test",self.kid)["token"]
        with self.assertRaises(PulseError):
            self.client().submit(WINDOW,consent=True)
        self.assertTrue(self.client(fresh).submit(WINDOW,consent=True)["valid"])
        self.now+=7200
        with self.assertRaises(PulseError):
            self.client(fresh).submit(WINDOW,consent=True)

    def test_close_removes_token(self):
        self.admin.close_session("test")
        with self.assertRaises(PulseError):
            self.client().submit(WINDOW,consent=True)
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM participant_tokens").fetchone()[0],0)

    def test_origin_rules(self):
        for origin in ("http://127.0.0.1.evil.example","http://localhost.evil.example","https://user@example.com","https://example.com/path","https://example.com?token=x"):
            with self.assertRaises(ValueError):
                PulseAPI(origin,self.token)
        with self.assertRaises(ValueError):
            ParticipantClient(self.origin,"test",self.device,self.token)

    def test_capture_cleanup(self):
        capture=Mock()
        client=Mock()
        client.submit.side_effect=PulseError("test")
        with self.assertRaises(PulseError):
            run(client,capture,consent=True,windows=1)
        capture.stop.assert_called_once()
        capture.reset_mock()
        with self.assertRaises(ValueError):
            run(client,capture)
        capture.start.assert_not_called()


if __name__=="__main__":
    unittest.main()
