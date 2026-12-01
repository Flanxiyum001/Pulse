"""Offline preregistered beta evaluation. Never uploads participant data."""
import argparse
import hashlib
import json
import math
import platform
import random
import re
import statistics
from pathlib import Path

from pulse import baseline, dataset, evaluate, model
from pulse.dataset import SessionMeta, Window

SPLITS = ("train", "calibration", "test")
GROUPS = ("participants", "devices", "families")
LIMITS = {"max_far": 0.05, "max_frr": 0.02, "min_coverage": 0.8,
          "max_worst_participant_frr": 0.10}
MIN_TEST_PEOPLE = 30
MIN_TEST_FAMILIES = 2


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def source_digest():
    # Fingerprint the evaluator and scorer implementation; not a signed provenance claim.
    return digest({m.__name__: hashlib.sha256(Path(m.__file__).read_bytes()).hexdigest()
                   for m in (baseline, dataset, evaluate, model)} |
                  {"beta": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()})


def parse_json(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError("duplicate JSON key")
            result[k] = v
        return result
    def bad(_):
        raise ValueError("nonfinite JSON value")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def read_json(path):
    return parse_json(Path(path).read_text(encoding="utf-8"))


def validate_plan(plan):
    if not isinstance(plan, dict) or set(plan) != {"version", "mode", "groups", "limits"}:
        raise ValueError("invalid plan fields")
    if type(plan["version"]) is not int or plan["version"] != 1 or plan["mode"] not in ("synthetic", "recorded"):
        raise ValueError("invalid plan version or mode")
    groups = plan["groups"]
    if not isinstance(groups, dict) or set(groups) != set(SPLITS):
        raise ValueError("three explicit splits required")
    seen = {kind: set() for kind in GROUPS}
    for split in SPLITS:
        group = groups[split]
        if not isinstance(group, dict) or set(group) != set(GROUPS):
            raise ValueError("participant, device and family assignments required")
        for kind in GROUPS:
            values = group[kind]
            if not isinstance(values, list) or not values or not all(
                isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", v) for v in values
            ) or len(set(values)) != len(values):
                raise ValueError("invalid or duplicate group codes")
            if seen[kind].intersection(values):
                raise ValueError("group leakage across splits: " + kind)
            seen[kind].update(values)
    limits = plan["limits"]
    if not isinstance(limits, dict) or set(limits) != set(LIMITS) or any(
        type(v) not in (int, float) or not 0 <= v <= 1 for v in limits.values()
    ):
        raise ValueError("invalid preregistered limits")
    return plan


def load_strict(root):
    """Reject incomplete/misnamed pairs rather than silently skipping them."""
    root = Path(root)
    if not root.is_dir():
        raise ValueError("dataset directory missing")
    metas = {p.name[:-10]: p for p in root.glob("*.meta.json")}
    data = {p.stem: p for p in root.glob("*.jsonl")}
    if not metas or set(metas) != set(data):
        raise ValueError("dataset has missing or orphaned session files")
    rows = []
    for ident, path in sorted(metas.items()):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ident):
            raise ValueError("invalid session identifier")
        if path.is_symlink() or data[ident].is_symlink():
            raise ValueError("symlinked dataset files are not supported")
        meta = SessionMeta(**read_json(path))
        meta.validate()
        if meta.session_id != ident:
            raise ValueError("session ID mismatch")
        count = 0
        with data[ident].open(encoding="utf-8") as file:
            for line in file:
                if not line.strip():
                    continue
                summary = parse_json(line)
                if not isinstance(summary, dict):
                    raise ValueError("invalid window")
                # Reject NaN/Infinity rather than silently interpreting as missing.
                canonical(summary)
                rows.append(Window(meta, summary))
                count += 1
        if not count:
            raise ValueError("empty session")
    return rows


def validate_rows(rows, plan, split):
    group = plan["groups"][split]
    seen = {k: set() for k in GROUPS}
    sessions = {}
    for w in rows:
        m = w.meta
        m.validate()
        if m.session_id in sessions and sessions[m.session_id] != m:
            raise ValueError("inconsistent session metadata")
        sessions[m.session_id] = m
        seen["devices"].add(m.device)
        if m.label == "human":
            seen["participants"].add(m.participant)
            if not re.fullmatch(r"P[0-9]{2,4}", m.participant) or m.consent is not True:
                raise ValueError("human participant code or consent invalid")
            expected = "recorder" if plan["mode"] == "recorded" else "fixture"
            if m.source != expected:
                raise ValueError("human data provenance does not match mode")
        else:
            if m.source != "synthetic:" + m.condition:
                raise ValueError("automated family must match declared synthetic source")
            seen["families"].add(m.condition)
    for kind in GROUPS:
        if seen[kind] != set(group[kind]):
            raise ValueError(f"{split} {kind} differ from preregistered assignment")
    if {w.meta.label for w in rows} != {"human", "automated"}:
        raise ValueError("each split needs both labels")
    return set(sessions)


def score_rows(rows, scorer):
    result = []
    for w in rows:
        value = scorer(w.summary)
        if value is not None and (type(value) not in (int, float) or not math.isfinite(value)):
            raise ValueError("invalid scorer output")
        result.append((w, value))
    return result


def rate(n, d):
    return n / d if d else None


def counts(rows, threshold):
    n = len(rows)
    accepted = sum(s is not None and s > threshold for _, s in rows)
    rejected = sum(s is not None and s <= threshold for _, s in rows)
    abstained = n - accepted - rejected
    return {"windows": n, "accepted": accepted, "rejected": rejected,
            "abstained": abstained, "coverage": rate(accepted+rejected, n),
            "accept_all": rate(accepted,n), "reject_all": rate(rejected,n),
            "accept_scored": rate(accepted, accepted+rejected),
            "reject_scored": rate(rejected, accepted+rejected)}


def clustered(rows, threshold, group_of, error):
    groups = {}
    for w,s in rows:
        groups.setdefault(group_of(w), []).append((w,s))
    metrics = [counts(g,threshold) for g in groups.values()]
    key = error + "_all"
    values = [m[key] for m in metrics]
    # Resample entire groups, not correlated windows. Descriptive, not a guarantee.
    interval = None
    if len(values) >= 5:
        rng = random.Random(904)
        draws = sorted(statistics.mean(rng.choices(values,k=len(values))) for _ in range(2000))
        interval = [draws[49],draws[1949]]
    return {"groups":len(values), "macro_error_all":statistics.mean(values) if values else None,
            "macro_error_95pct_bootstrap":interval,
            "worst_error_all":max(values,default=None),
            "worst_error_scored":max((m[error+"_scored"] for m in metrics
                                      if m[error+"_scored"] is not None),default=None),
            "min_group_coverage":min((m["coverage"] for m in metrics),default=None)}


def metrics(rows, threshold):
    human = [(w,s) for w,s in rows if w.meta.label == "human"]
    bots = [(w,s) for w,s in rows if w.meta.label == "automated"]
    h,a = counts(human,threshold),counts(bots,threshold)
    by_family = {family:counts([(w,s) for w,s in bots if w.meta.condition == family],threshold)
                 for family in sorted({w.meta.condition for w,_ in bots})}
    return {"automated_by_family":by_family,"human":h,"automated":a,"far_all":a["accept_all"],"frr_all":h["reject_all"],
            "far_scored":a["accept_scored"],"frr_scored":h["reject_scored"],
            "human_participants":clustered(human,threshold,lambda w:w.meta.participant,"reject"),
            "human_devices":clustered(human,threshold,lambda w:w.meta.device,"reject"),
            "automated_families":clustered(bots,threshold,lambda w:w.meta.condition,"accept")}


def threshold_for(rows, target):
    bots = sorted(s for w,s in rows if w.meta.label == "automated" and s is not None)
    if not bots:
        raise ValueError("no scored calibration automated windows")
    allowed = int(target * len(bots))
    return bots[max(0,len(bots)-1-allowed)]


def freeze(plan, train_rows, calibration_rows):
    validate_plan(plan)
    train_ids = validate_rows(train_rows,plan,"train")
    calibration_ids = validate_rows(calibration_rows,plan,"calibration")
    if train_ids & calibration_ids:
        raise ValueError("session leakage")
    fitted = model.train(train_rows)
    hybrid = model.HybridScorer(fitted)
    scorers = {"hybrid":hybrid,"regularity":evaluate.regularity_score}
    thresholds = {name:threshold_for(score_rows(calibration_rows,scorer),plan["limits"]["max_far"])
                  for name,scorer in scorers.items()}
    return {"version":1,"plan":plan,"source_sha256":source_digest(),
            "python":platform.python_version(),"model":fitted.to_dict(),
            "novelty_limit":hybrid.limit,"thresholds":thresholds,
            "development_sessions":sorted(train_ids | calibration_ids),
            "development_sha256":digest([[w.meta.__dict__,w.summary] for w in train_rows+calibration_rows])}


def run_test(frozen, test_rows, expected_digest):
    if digest(frozen) != expected_digest or frozen["version"] != 1:
        raise ValueError("frozen artifact digest mismatch")
    if frozen["source_sha256"] != source_digest() or frozen["python"] != platform.python_version():
        raise ValueError("evaluation code or Python version changed since freeze")
    plan = validate_plan(frozen["plan"])
    test_ids = validate_rows(test_rows,plan,"test")
    if test_ids.intersection(frozen["development_sessions"]):
        raise ValueError("test session appeared in development")
    scorers = {"hybrid":model.HybridScorer(model.LogisticModel.from_dict(frozen["model"]),frozen["novelty_limit"]),
               "regularity":evaluate.regularity_score}
    results = {name:metrics(score_rows(test_rows,scorer),frozen["thresholds"][name])
               for name,scorer in scorers.items()}
    h = results["hybrid"]
    limits = plan["limits"]
    def at_most(v,l): return v is not None and v <= l
    checks = {"far_scored":at_most(h["far_scored"],limits["max_far"]),
              "frr_scored":at_most(h["frr_scored"],limits["max_frr"]),
              "human_coverage":h["human"]["coverage"] >= limits["min_coverage"],
              "automated_coverage":h["automated"]["coverage"] >= limits["min_coverage"],
              "worst_participant_frr_scored":at_most(h["human_participants"]["worst_error_scored"],limits["max_worst_participant_frr"]),
              "min_participant_coverage":h["human_participants"]["min_group_coverage"] >= limits["min_coverage"],
              "test_participant_count":h["human_participants"]["groups"] >= MIN_TEST_PEOPLE,
              "test_family_count":h["automated_families"]["groups"] >= MIN_TEST_FAMILIES,
              "min_family_coverage":h["automated_families"]["min_group_coverage"] >= limits["min_coverage"]}
    return {"version":1,"mode":plan["mode"],"frozen_sha256":expected_digest,
            "thresholds":frozen["thresholds"],"limits":limits,"test":results,
            "test_sha256":digest([[w.meta.__dict__,w.summary] for w in test_rows]),
            "checks":checks,"numeric_checks_met":all(checks.values()),
            "release_authorized":False,
            "limitations":["Source and consent are operator assertions; not verified by code.",
                           "Automated comparisons are synthetic, not real-world attack coverage.",
                           "Intervals resample groups and are exploratory; few groups give unstable estimates.",
                           "Numeric checks never authorize deployment or enforcement."]}


def write_new(path, value):
    with Path(path).open("x",encoding="utf-8") as file:
        json.dump(value,file,indent=2,allow_nan=False)
        file.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd",required=True)
    f = sub.add_parser("freeze")
    for arg in ("plan","train","calibration","out"):
        f.add_argument("--"+arg,required=True)
    t = sub.add_parser("test")
    for arg in ("frozen","sha256","test","out"):
        t.add_argument("--"+arg,required=True)
    args = parser.parse_args()
    try:
        if args.cmd == "freeze":
            artifact = freeze(read_json(args.plan),load_strict(args.train),load_strict(args.calibration))
            write_new(args.out,artifact)
            print("Frozen SHA-256:",digest(artifact))
        else:
            report = run_test(read_json(args.frozen),load_strict(args.test),args.sha256)
            write_new(args.out,report)
            print("Report saved; numeric checks met:",report["numeric_checks_met"],"; release authorized: False")
    except (ValueError,TypeError,KeyError,OSError,OverflowError) as exc:
        parser.exit(2,"Evaluation stopped: invalid configuration/data or output already exists.\n")


if __name__ == "__main__":
    main()
