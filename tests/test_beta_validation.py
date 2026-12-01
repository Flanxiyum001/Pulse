import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pulse import beta_validation as beta
from pulse.dataset import SessionMeta, Window


def plan():
    return {"version":1,"mode":"synthetic","limits":dict(beta.LIMITS),
            "groups":{
                "train":{"participants":["P01"],"devices":["d1"],"families":["macro"]},
                "calibration":{"participants":["P02"],"devices":["d2"],"families":["jitter"]},
                "test":{"participants":["P03"],"devices":["d3"],"families":["smooth"]}}}


def fixture(split, human_count=3):
    i = beta.SPLITS.index(split)+1
    family = plan()["groups"][split]["families"][0]
    human = SessionMeta(f"h{i}", "human", f"P0{i}", f"d{i}", "fixture",
                        "fixture", "synthetic", True)
    automated = SessionMeta(f"a{i}", "automated", "SYN-"+family, f"d{i}", family,
                            "synthetic:"+family, "synthetic")
    def summary(var):
        return {"window_s":5,"motion":{"event_count":100,"interval_mean_ms":8,
                 "interval_std_ms":var,"motion_mean":5,"motion_std":var},
                "keys":{},"path":{},"injected_count":0}
    return [Window(human,summary(3+j/10)) for j in range(human_count)]+[
        Window(automated,summary(.01+j/100)) for j in range(3)]


class BetaTests(unittest.TestCase):
    def test_freeze_and_real_scorer_smoke(self):
        p=plan()
        artifact=beta.freeze(p,fixture("train"),fixture("calibration"))
        report=beta.run_test(artifact,fixture("test"),beta.digest(artifact))
        self.assertEqual(report["mode"],"synthetic")
        self.assertEqual(report["test"]["hybrid"]["human"]["windows"],3)
        self.assertIn("smooth",report["test"]["regularity"]["automated_by_family"])
        self.assertFalse(report["checks"]["test_participant_count"])
        self.assertFalse(report["numeric_checks_met"])
        self.assertFalse(report["release_authorized"])
        self.assertNotIn("P03",json.dumps(report))
        self.assertEqual(report,beta.run_test(artifact,fixture("test"),beta.digest(artifact)))

    def test_all_group_leakage_rejected(self):
        for group in beta.GROUPS:
            p=plan()
            p["groups"]["test"][group]=p["groups"]["train"][group]
            with self.assertRaises(ValueError):
                beta.validate_plan(p)

    def test_wrong_assignment_rejected(self):
        with self.assertRaises(ValueError):
            beta.validate_rows(fixture("train"),plan(),"test")

    def test_real_mode_rejects_simulated_humans(self):
        p=plan()
        p["mode"]="recorded"
        with self.assertRaises(ValueError):
            beta.validate_rows(fixture("train"),p,"train")

    def test_no_consent_rejected(self):
        rows=fixture("train")
        w=rows[0]
        rows[0]=Window(SessionMeta(**dict(w.meta.__dict__,consent=False)),w.summary)
        with self.assertRaises(ValueError):
            beta.validate_rows(rows,plan(),"train")

    def test_frozen_artifact_tamper(self):
        artifact=beta.freeze(plan(),fixture("train"),fixture("calibration"))
        expected=beta.digest(artifact)
        artifact["thresholds"]["hybrid"]=0.5
        # Guarantee mismatch even if the fixture happened to tune to 0.5.
        artifact["python"]="tampered"
        with self.assertRaisesRegex(ValueError,"digest"):
            beta.run_test(artifact,fixture("test"),expected)

    def test_code_change_rejected(self):
        artifact=beta.freeze(plan(),fixture("train"),fixture("calibration"))
        with patch.object(beta,"source_digest",return_value="different"):
            with self.assertRaisesRegex(ValueError,"changed"):
                beta.run_test(artifact,fixture("test"),beta.digest(artifact))

    def test_test_session_leakage(self):
        artifact=beta.freeze(plan(),fixture("train"),fixture("calibration"))
        rows=fixture("test")
        w=rows[0]
        rows=[Window(SessionMeta(**dict(v.meta.__dict__,session_id="h1")),v.summary)
              if v.meta==w.meta else v for v in rows]
        with self.assertRaisesRegex(ValueError,"appeared"):
            beta.run_test(artifact,rows,beta.digest(artifact))

    def test_abstentions_and_denominators(self):
        h1,h2,h3,a1,a2,a3=fixture("test")
        report=beta.metrics([(h1,.9),(h2,.1),(h3,None),(a1,.9),(a2,.1),(a3,None)],.5)
        self.assertEqual(report["far_scored"],.5)
        self.assertEqual(report["frr_scored"],.5)
        self.assertEqual(report["far_all"],1/3)
        self.assertEqual(report["human"]["coverage"],2/3)
        self.assertEqual(report["human"]["abstained"],1)
        self.assertIsNone(report["human_participants"]["macro_error_95pct_bootstrap"])

    def test_group_bootstrap_uses_group_not_window_count(self):
        rows=[]
        for i in range(5):
            meta=SessionMeta(f"h{i}","human",f"P{i:02}",f"d{i}","fixture","fixture","synthetic",True)
            rows.extend((Window(meta,{}),0 if i==0 else 1) for _ in range(100 if i==0 else 1))
        result=beta.clustered(rows,.5,lambda w:w.meta.participant,"reject")
        self.assertEqual(result["groups"],5)
        self.assertAlmostEqual(result["macro_error_all"],.2)
        self.assertIsNotNone(result["macro_error_95pct_bootstrap"])

    def test_loader_rejects_orphan_and_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)
            (path/"h1.jsonl").write_text("{}\n")
            with self.assertRaises(ValueError):
                beta.load_strict(path)
            (path/"h1.meta.json").write_text(json.dumps(fixture("train")[0].meta.__dict__))
            self.assertEqual(len(beta.load_strict(path)),1)
            (path/"h1.jsonl").write_text('{"motion":1,"motion":2}\n')
            with self.assertRaises(ValueError):
                beta.load_strict(path)

    def test_report_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"report.json"
            beta.write_new(path,{"test":True})
            with self.assertRaises(FileExistsError):
                beta.write_new(path,{"test":False})


if __name__ == "__main__":
    unittest.main()
