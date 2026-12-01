# Independent beta and validation (v0.9)

Status: **validation tooling, not a completed beta**. No partner, volunteers, real recordings, performance results or release approval are assumed. Run offline and review-only. No account restriction, ban, leaderboard action or payout may depend on this evaluation.

## 1. Prepare the study

Start with an adult-only, voluntary, independent small feasibility study. Fill in the [participant information and consent form](consent-form.md) with a real researcher contact, deletion date, local storage location and withdrawal process. Obtain permission for game testing; never automate live games or test against another service. Complete applicable privacy/legal review before recruiting. Avoid collecting names, IDs, typed text, raw traces or sensitive activity. Store consent records separately, encrypted, with access limited to the researcher. Codes are pseudonymous, not anonymous.

Record hardware/OS build, input-device class, polling settings and activity condition using non-identifying codes; a physical device must have the same code across all sessions (including shared devices). Plan separate cohorts of people AND devices for train, calibration and final test; if two participants share a physical device they must be in the same split. Use one stable code per automation family and assign whole families to separate splits. Synthetic automation is generated offline only. For a preliminary target, seek at least 30 *held-out* consenting participants plus distinct development cohorts, and at least two held-out synthetic families; more may be needed for credible error bounds. The supplied four generator families constrain how much can be held out. Do not relabel the same generator as a new family.

Keep private/ or data/ on encrypted local storage. Create separate train, calibration and test directories. Human sessions must use the recorder, with recorded consent. For synthetic-only pipeline tests use source "fixture" for the human-labeled fixtures, never pretend these represent humans. The tool accepts automated comparisons labeled synthetic:<family> only. It does not verify operator claims or detect duplicate physical devices behind changed codes. Real-world replay or new attack experiments need a separate controlled protocol and consent.

## 2. Preregister and freeze

Copy [example plan](beta-plan.example.json) to private/plan.json; it is a synthetic assignment example, not a real cohort. Set mode to recorded for actual recorder data and enter the exact planned participant, device and automation-family codes per split. A synthetic device code must also be distinct across splits (e.g. use the dataset.write_synthetic device parameter). Every listed group must be represented in the corresponding dataset. The strict loader expects complete session metadata and JSONL pairs. Do not put raw data, consent forms, private plans, models or reports in Git.

Choose numeric limits before looking at results. Defaults in the example are proposals, not agreed release criteria: scored FAR <= 5%, scored FRR <= 2%, coverage >= 80% per label, participant and family, worst participant scored FRR <= 10%. Agree stricter or different criteria independently as appropriate. A second researcher should keep the final holdout inaccessible until development freeze. The CLI does not enforce filesystem isolation or a one-time test; the process must.

```bash
python -m pulse.beta_validation freeze --plan private/plan.json --train data/train --calibration data/calibration --out private/frozen.json
```

This trains the existing logistic model only on training rows, builds HybridScorer, and tunes independent hybrid and regularity-baseline thresholds using calibration automated scores. The output freezes exact thresholds, model, development fingerprint, group assignments, source fingerprints and Python version. Preserve the printed SHA-256 independently (e.g. dated private study record). A hash does not authenticate the study or prove the holdout was untouched.

## 3. Evaluate the held-out set

```bash
python -m pulse.beta_validation test --frozen private/frozen.json --sha256 FROZEN_SHA256 --test data/test --out private/report.json
```

Replace FROZEN_SHA256 with the independently recorded value. The tool rejects changed artifacts/code/runtime, overlapping declared groups, unexpected source/consent, repeated development session IDs and incomplete datasets. It does not automatically change thresholds or overwrite an existing report. Holdout results must not be used to tune the same study; any subsequent iteration needs a newly preregistered independent holdout.

The private JSON report includes raw counts (accepted/rejected/abstained), coverage, FAR and FRR using both all-window and scored-only denominators, grouped macro rates, worst group error, minimum group coverage, per-family counts, and descriptive 95% percentile bootstrap intervals for macro all-window error when at least five groups exist. Bootstrap resamples whole participants, devices or families, not individual windows. With few groups or correlated participants/devices, intervals are unstable and not formal release confidence bounds. The regularity baseline is reported separately; its score is not a probability. FAR = automated accepted, FRR = human rejected; abstentions are neither, but must be reported and cannot be hidden by low error rates. No per-person IDs are emitted in the report. Family names and small aggregates can still disclose information; review before sharing. Report fingerprints are not public identifiers.

Numeric checks are preliminary, never release authorization. Synthetic results cannot establish real-world accuracy. Even zero observed errors cannot prove a low population error rate. Report failures and subgroup limitations, and have an independent reviewer assess protocol, adequacy and accessibility. If data cannot establish the goals, do not launch.

## 4. Hardware acceptance and resource measurement

Use the [hardware test record](beta-hardware-template.md) for each of at least three separate Windows PCs. Measure CPU and working set with Task Manager/Performance Monitor at baseline and while recording; record sampling interval, duration, hardware and capture settings. Report median and peak (or explicitly unavailable), dropped/incomplete windows, capture failures, user-visible start/stop behavior, idle behavior and cursor-lock compatibility. Test on accessibility setups voluntarily, without treating accessibility as suspicious. No measurements are supplied.

## 5. Withdrawal and independent review

Before collecting data, rehearse deletion with dummy files: stop capture, locate all session pairs for the participant code, delete under operator control, remove corresponding consent linkage when permitted, remove tournament roster/evidence if present, revoke relevant credentials, and document backup expiry. Do not automatically erase unrelated shared keys or other participants' records. If data has influenced a model/frozen study, mark affected artifacts invalid, remove them from use and retrain/re-freeze only with a new independent holdout. Document the withdrawal without keeping behavioral data. Already published aggregate results may not be individually reversible; explain this before consent.

Ask an independent developer to follow the current main-branch SDK docs from a clean checkout and record setup friction, protocol failures and ambiguities. Keep a support/withdrawal contact and feedback log without personal details. Complete [launch checklist](launch-checklist.md), including security review and privacy gates, before any public deployment. This milestone adds no hosted beta or real participant results.
