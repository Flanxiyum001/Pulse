# Field study and independent security audit handoff

Status: not started. No actual participants, measured behavioral accuracy, external reviewer, funded engagement or audit opinion documented. The owner must authorize any recruitment, spend or access. Keep this coordination record private once populated. The code is a private research preview, never a basis for bans, identity verification or automatic penalties.

## Candidate and roles

Pin an exact reviewed commit, record its SHA, OS/Python versions, model digest and CI run URLs. The baseline consolidated main inspected for this handoff was 61251bdf87843ea118ed4e09e96c20922ab3fe84; select the actual study commit after reviewing subsequent changes. CI previously passed on the stacked PRs, but this merge commit had no direct checks at inspection. Main push CI is enabled by the handoff PR; do not treat a different commit's green checks as evidence for the study revision.

Assign a study operator to collect consent and conduct sessions, a holdout custodian to independently control the test data until freeze, and a reviewer uninvolved in the classifier's development. Separately engage an external security assessor who did not author the implementation. A qualified person can fill more than one nonconflicting role; document independence and conflicts. No organization or volunteer base is assumed.

## Behavioral study execution

1. **Feasibility:** follow first-windows-validation.md on three distinct Windows PCs; check capture, stop/close, idle, no unintended file/network writes, CPU and memory. Include mouse and trackpad if available. Stop if capture cannot be terminated. Rehearse withdrawal using dummy files.
2. **Protocol:** complete and review consent-form.md (adults only, offline recorder). Recruit separately from any game or organization; participation voluntary, no account consequences. Approve private storage, access, deletion date, compensation if any, and researcher contact. Use stable nonidentifying participant and physical-device codes. Keep linkage separate. A shared device forces people into the same split. Record eligibility and exclusions before scoring.
3. **Cohorts:** at least 30 independent held-out adult participants, plus separately recruited development cohorts. As a planning example only, 15 training + 15 calibration + 30 final holdout = 60 total, subject to an independently justified sample-size plan and availability. Include different hardware/polling rates, activity types and voluntary accessibility configurations; do not collect diagnoses. Do not count repeated five-second windows as independent people.
4. **Session schedule (proposed):** 2 minutes familiarization (excluded), 2 minutes normal mouse use, 2 minutes typing harmless practice text, 2 minutes idle/mixed transitions, 4 minutes permitted offline aim/game activity. Approximately 12 minutes excluding setup and breaks. Use the same five-second window length and condition definitions across splits; adjust before preregistration, not after seeing scores. Keep exploratory data out of final holdout. Stop immediately on withdrawal, capture failure or sensitive activity. Log actual duration, incomplete windows and exclusions without identifiers. Do not run automation against other services.
5. **Comparison:** independently assign the four existing synthetic generator families to train, calibration and test (one, one, two respectively). Synthetic comparisons are not observed real-world cheating. A separate approved controlled study of genuine replay/hardware emulation is required to evaluate those threats; the current recorded-mode evaluator cannot label real attacks as automated without additional validated provenance and protocol changes. Never mislabel them as synthetic.
6. **Freeze:** use beta-validation.md and the plan schema to record split membership, thresholds, coverage targets, exclusions and intended metrics before viewing test results. Train/calibrate only development cohorts; holdout custodian records the SHA-256 independently, then permits a single final evaluation. Any tuning after holdout access requires new independent test data.
7. **Report:** disclose all scored and abstained windows, FAR/FRR denominators, participant/device/family variation, minimum group coverage, uncertainty and all failures. A preliminary target is scored FAR <=5%, scored FRR <=2%, coverage >=80%, worst participant scored FRR <=10%; these are proposed research targets, not production guarantees. Report actual results even if they fail. A sample of 30 independent people with zero people experiencing a specified failure has a one-sided exact 95% upper binomial bound of about 9.5% for that *person-level* endpoint, not 2%. For a 2% upper bound with zero such events, at least 149 independent people would be needed under that simplified model. Window-level outcomes are clustered; choose a meaningful endpoint and power/precision analysis with a statistician. Do not substitute the person-level calculation for window-level FRR or an actual power analysis.
8. **Decision:** independent reviewer signs a written methodological assessment, including sample representativeness, limitations, privacy and accessibility. No numeric pass alone authorizes launch. Keep raw records, models, private reports and consent forms out of Git, Discord and public issue trackers.

### Private evidence record (blank)

| Evidence | Reference/status |
|---|---|
| Study protocol version and pinned commit | Not collected |
| Reviewed consent and deletion procedure | Not collected |
| Hardware acceptance records | Not collected |
| Actual participants/devices by split | Not collected |
| Frozen model/policy SHA-256 | Not collected |
| Independently controlled holdout report | Not collected |
| Statistical and accessibility review | Not collected |
| Withdrawal rehearsal evidence | Not collected |

## External security audit

### Scope and authorization

Send an external assessor the pinned source revision, build instructions, dependency inventory, protocol and data-flow docs, internal findings (security-review.md), relevant CI records and the exact planned deployment topology. Supply only disposable test credentials and synthetic inputs. Agree written scope, authorization, excluded systems, handling of sensitive findings, stop conditions, deliverables, cost and retest before work. Do not authorize testing third-party games, production services or real participants. No external assessor is currently engaged.

| Workstream | Required review |
|---|---|
| Windows client | Raw Input lifecycle, shutdown, buffer bounds, no unintended data egress, local storage, accessibility |
| Protocol/API | Canonicalization, validation, freshness, replay and concurrency, session authorization, credential revocation, abusive request handling |
| TPM/CNG and authority | Physical key behavior, non-exportability, EK chain and AK credential activation trust bootstrap, restricted AK policy, TPM2_Certify parsing and binding, issuer trust/rotation, compromised client limitations |
| Deployment | TLS and rate limits, tenant isolation, secrets, backup/restore replay behavior, retention/deletion, incident recovery; separately review actual infrastructure when built |
| Supply chain/distribution | Dependency inventory and vulnerabilities, build provenance, installer/updater trust, Authenticode signer and timestamp, clean install/uninstall |
| Product boundary | Review-only claims, false positives, abuse of assessments, privacy and withdrawal |

Prioritize open findings P-05 through P-10 and independently retest P-01 through P-04. The authority issuer and signing scripts are research previews. No hardware trust is established by a local provider flag or software test fixture. The current loopback services must not be publicly exposed. Document inherent limitations that cannot be solved with key custody alone.

### Deliverables

Require a dated report identifying exact revision/environment, methods, coverage/exclusions, findings with severity and rationale, evidence/reproduction within authorized scope, remediation recommendations and an explicit retest report. Track each item as open, fixed-awaiting-retest, independently verified, or explicitly accepted residual risk with rationale and owner. A report is not a certification; do not claim an audit pass if scope excludes unresolved high-risk components. Before release, require independent retest of fixes and documented owner decision on residual risk, separate privacy/legal approval and actual behavioral results.

### Private audit evidence record (blank)

| Evidence | Reference/status |
|---|---|
| Independent assessor and conflicts disclosure | Not engaged |
| Written scope/authorization and cost approval | Not collected |
| Pinned commit and build/dependency inventory | Not collected |
| External report and finding register | Not collected |
| Remediation and independent retest | Not collected |
| Explicit residual-risk and release decision | Not authorized |

## Next actions

Owner: choose a Windows test PC and private encrypted storage; complete the first hardware run. Study lead: arrange consent review and independent holdout custody before enrolling adults. Owner: request audit proposals using the scope above; do not share secrets or private study data. These gates require real people and evidence; creating this document completes neither.