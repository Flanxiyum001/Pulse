import copy
import unittest
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pulse.session_attestation import Verifier, public_bytes, sign, behavioral_claim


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
        self.claim = {"label": "human_like", "score_bps": 5000, "policy_sha256": "a"*64}
        self.envelope = sign(self.key, self.challenge, self.claim)

    def verify(self, e=None, **kw):
        context = {"session_id": "session", "expected_key_id": self.kid}
        context.update(kw)
        return self.verifier.verify(self.envelope if e is None else e, **context)

    def test_valid_and_replay(self):
        self.assertEqual(self.verify(), (True, "ok"))
        self.assertFalse(self.verify()[0])

    def test_tamper_does_not_consume(self):
        e = copy.deepcopy(self.envelope)
        e["claim"]["label"] = "needs_review"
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
            sign(Ed25519PrivateKey.generate(), self.challenge, self.claim)

    def test_modified_challenge(self):
        c = dict(self.challenge, expires_at=self.challenge["expires_at"]+1)
        self.assertEqual(self.verify(sign(self.key, c, self.claim)), (False, "challenge_mismatch"))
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
        for e in ({}, {"challenge": [], "claim": {}, "signature": ""}, dict(self.envelope, signature="zz")):
            self.assertEqual(self.verify(e), (False, "malformed"))
        for score in (True, -1, 10001, float("nan"), None):
            with self.assertRaises(ValueError):
                sign(self.key, self.challenge, dict(self.claim, score_bps=score))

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

    def test_claim_minimization(self):
        class Model:
            def to_dict(self):
                return {"version": 3}
        class Scorer:
            model = Model()
            limit = 8.0
            def __call__(self, window):
                return None
        claim = behavioral_claim(Scorer(), {"private": "not included"})
        self.assertEqual(set(claim), {"label", "score_bps", "policy_sha256"})
        self.assertTrue(self.verify(sign(self.key, self.challenge, claim))[0])


if __name__ == "__main__":
    unittest.main()
