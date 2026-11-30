import copy
import unittest
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import Verifier, normalize_window, public_bytes, sign

WINDOW = {"window_s": 5.0, "motion": {"event_count": 40, "interval_mean_ms": 8.123456789},
          "keys": {"keystroke_count": 3}, "injected_count": 0,
          "path": {"velocity_autocorr": 0.9}, "regularity": {"status": "no_flags", "reasons": []}}


class Clock:
    now = 1000

    def __call__(self):
        return self.now


class AttestationTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.verifier = Verifier(ttl=10, clock=self.clock, monotonic=self.clock)
        self.key = Ed25519PrivateKey.generate()
        self.kid = self.verifier.enroll(public_bytes(self.key.public_key()))
        self.challenge = self.verifier.issue(self.kid, "session")
        self.envelope = sign(self.key, self.challenge, WINDOW)

    def verify(self, e=None, **kw):
        context = {"session_id": "session", "expected_key_id": self.kid}
        context.update(kw)
        return self.verifier.verify(self.envelope if e is None else e, **context)

    def test_valid_and_replay(self):
        self.assertEqual(self.verify(), (True, "ok"))
        self.assertFalse(self.verify()[0])

    def test_tamper_does_not_consume(self):
        e = copy.deepcopy(self.envelope)
        e["window"]["injected_count"] = 5
        self.assertEqual(self.verify(e), (False, "bad_signature"))
        self.assertTrue(self.verify()[0])

    def test_expiry_boundary(self):
        self.clock.now += 10
        self.assertFalse(self.verify()[0])

    def test_wrong_context(self):
        self.assertFalse(self.verify(session_id="other")[0])
        self.assertFalse(self.verify(expected_key_id="b"*64)[0])
        self.assertTrue(self.verify()[0])

    def test_wrong_signer(self):
        with self.assertRaises(ValueError):
            sign(Ed25519PrivateKey.generate(), self.challenge, WINDOW)

    def test_modified_challenge(self):
        c = dict(self.challenge, expires_at=self.challenge["expires_at"]+1)
        self.assertEqual(self.verify(sign(self.key, c, WINDOW)), (False, "challenge_mismatch"))
        self.assertTrue(self.verify()[0])

    def test_revoke(self):
        self.verifier.revoke(self.kid)
        self.assertFalse(self.verify()[0])
        with self.assertRaises(ValueError):
            self.verifier.issue(self.kid, "session")

    def test_unknown_key(self):
        with self.assertRaises(ValueError):
            self.verifier.issue("b"*64, "session")

    def test_bad_schema(self):
        for e in ({}, {"challenge": [], "window": {}, "signature": ""},
                  dict(self.envelope, signature="zz"),
                  {"challenge": self.challenge, "claim": {}, "signature": "0"*128}):
            self.assertEqual(self.verify(e), (False, "malformed"))
        for bad in ({}, {"window_s": 5}, dict(WINDOW, unexpected=1),
                    dict(WINDOW, motion=[1]), dict(WINDOW, injected_count=True),
                    dict(WINDOW, motion={"Bad-Key": 1}),
                    dict(WINDOW, motion={"x": "y" * 65}),
                    dict(WINDOW, motion={f"k{'_'*i}": 1.5 for i in range(32)}) | {"keys": {"a": [{"b": [1]}]}}):
            with self.assertRaises(ValueError):
                sign(self.key, self.challenge, bad)

    def test_normalization(self):
        w = normalize_window(dict(WINDOW, motion={"event_count": 1, "x": float("nan"), "y": 1/3}))
        self.assertIsNone(w["motion"]["x"])
        self.assertEqual(w["motion"]["y"], 0.333333)
        self.assertEqual(self.envelope["window"]["motion"]["interval_mean_ms"], 8.123457)

    def test_atomic_consumption(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.verify()[0], range(32)))
        self.assertEqual(sum(results), 1)

    def test_restart_invalidates_challenges(self):
        other = Verifier()
        other.enroll(public_bytes(self.key.public_key()))
        self.assertFalse(other.verify(self.envelope, session_id="session", expected_key_id=self.kid)[0])

    def test_capacity_and_expiry(self):
        v = Verifier(ttl=1, limit=1, clock=self.clock, monotonic=self.clock)
        kid = v.enroll(public_bytes(self.key.public_key()))
        v.issue(kid, "session")
        with self.assertRaises(ValueError):
            v.issue(kid, "session")
        self.clock.now += 1
        v.issue(kid, "session")

    def test_old_claim_protocol_rejected(self):
        old = {"challenge": dict(self.challenge, version=1),
               "claim": {"label": "human_like", "score_bps": 10000, "policy_sha256": "a"*64},
               "signature": "0"*128}
        self.assertEqual(self.verify(old), (False, "malformed"))

if __name__ == "__main__":
    unittest.main()
