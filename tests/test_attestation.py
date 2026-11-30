import unittest
from research.attestation import Verifier, create_attestation

KEY = b"k" * 32


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class AttestationTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.v = Verifier({"dev1": KEY}, ttl_s=30, clock=self.clock)

    def att(self, nonce, session="s1", key=KEY):
        return create_attestation("dev1", key, session, {"event_count": 5},
                                  nonce, now=self.clock())

    def test_valid_then_replay(self):
        a = self.att(self.v.issue_nonce("s1"))
        self.assertEqual(self.v.verify(a), (True, "ok"))
        self.assertEqual(self.v.verify(a), (False, "unknown_or_used_nonce"))

    def test_tampered(self):
        a = self.att(self.v.issue_nonce("s1"))
        a["payload"]["features"]["event_count"] = 999
        self.assertEqual(self.v.verify(a), (False, "bad_signature"))

    def test_wrong_key(self):
        a = self.att(self.v.issue_nonce("s1"), key=b"x" * 32)
        self.assertEqual(self.v.verify(a), (False, "bad_signature"))

    def test_session_mismatch(self):
        a = self.att(self.v.issue_nonce("s1"), session="s2")
        self.assertEqual(self.v.verify(a), (False, "session_mismatch"))

    def test_expired(self):
        a = self.att(self.v.issue_nonce("s1"))
        self.clock.t += 31
        self.assertEqual(self.v.verify(a), (False, "unknown_or_used_nonce"))

    def test_malformed(self):
        self.assertEqual(self.v.verify({}), (False, "malformed"))


if __name__ == "__main__":
    unittest.main()
