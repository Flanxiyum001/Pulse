import copy
import unittest
from unittest.mock import Mock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.recorder import WindowAggregator, RawInputSession
from pulse.session_attestation import Verifier, public_bytes, sign
from pulse.verification_api import assess
from tests.test_verification_api import AssessTests, WINDOW


class SecurityRegression(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.v=Verifier()
        self.kid=self.v.enroll(public_bytes(self.key.public_key()))
        self.challenge=self.v.issue(self.kid,"review")

    def test_nested_fields_and_text_rejected(self):
        for key,value in (("notes","sample"),("events",[1,2]),("event_count","40"),
                          ("event_count",-1),("event_count",1.5),("motion_mean",1e200)):
            w=copy.deepcopy(WINDOW)
            w["motion"][key]=value
            with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                sign(self.key,self.challenge,w)

    def test_regularities_are_allowlisted(self):
        w=dict(WINDOW,regularity={"status":"no_flags","reasons":["custom text"]})
        with self.assertRaises(ValueError):
            sign(self.key,self.challenge,w)

    def test_real_aggregator_shape_accepted(self):
        clock=Mock(return_value=0)
        agg=WindowAggregator(clock)
        agg.on_mouse(1,1)
        agg.on_key("test",True)
        clock.return_value=5000
        agg.on_key("test",False)
        envelope=sign(self.key,self.challenge,agg.flush())
        self.assertTrue(self.v.verify(envelope,session_id="review",expected_key_id=self.kid)[0])

    def test_stop_discards_and_blocks_late_callbacks(self):
        clock=Mock(return_value=0)
        agg=WindowAggregator(clock)
        session=RawInputSession(agg)
        agg.set_enabled(True)
        agg.on_mouse(1,1)
        agg.on_key("test",True)
        session.stop()
        agg.on_mouse(1,1)
        agg.on_key("test",False)
        clock.return_value=5000
        summary=agg.flush()
        self.assertEqual(summary["motion"]["event_count"],0)
        self.assertEqual(summary["keys"]["keystroke_count"],0)
        self.assertEqual(summary["keys"]["unpaired_count"],0)

    def test_timed_out_thread_retains_reference(self):
        agg=WindowAggregator(lambda:0)
        session=RawInputSession(agg)
        thread=Mock()
        thread.is_alive.return_value=True
        session._thread=thread
        session.stop()
        self.assertIs(session._thread,thread)
        with self.assertRaises(RuntimeError):
            session.start()

    def test_nonfinite_or_invalid_scores_abstain(self):
        for score in (float("nan"),float("inf"),-1,2,True,"wrong"):
            with self.subTest(score=score):
                result=assess(WINDOW,AssessTests.Scorer(score))
                self.assertEqual(result["result"],"invalid_window")
                self.assertIsNone(result["score_bps"])


if __name__=="__main__":
    unittest.main()
