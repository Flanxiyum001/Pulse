# Behavioral intelligence engine (v0.2)

This is a dependency-free, experimental nearest-centroid baseline, not a proof of humanity. It uses six features from v0.1 aggregate windows. It gives each training group equal weight and standardizes features using training data only. The separation score is a relative distance margin, not a calibrated probability. Sparse input, ambiguous distances and out-of-distribution examples cause abstention. Thresholds are provisional. Both mouse and keyboard activity are required; quiet, controller-only or accessibility-assisted sessions may be excluded.

## Consented dataset

No automatic export or logging is added. In a controlled research session with explicit permission, manually copy the displayed JSON aggregate into a local JSONL file, one row per window. If using the optional model, copy only the nested window object. Do not include identities, raw input, timestamps, participant names or device IDs. Use a random pseudonymous group, keeping all windows from the same participant/device-linked cohort in one group; use a separate cohort for holdout. The consent field records an operator assertion, not proof of informed consent. Obtain and document consent separately, and honor withdrawal/deletion. Never commit the dataset or trained model to GitHub.

Example (synthetic, not participant data):
```json
{"consent":true,"group":"random-cohort-a","label":"human","window":{"window_ms":1000,"mouse_events":30,"key_press_events":8,"mouse_interval_ms":{"count":29,"mean":20,"std":9},"key_press_interval_ms":{"count":7,"mean":100,"std":30},"cursor_step_px":{"count":29,"mean":5,"std":3}}}
```

Labels are operator-assigned controlled-condition labels: human or script. Do not treat them as identity attestations. For scripted research, generate aggregate fixtures offline; do not run automation against a game or third-party service. Collect multiple groups per class, with at least two eligible training groups per class plus a held-out group containing both labels (or multiple holdout groups). Avoid shared participants, devices or repeated scripts across train and holdout.

## Train and evaluate locally

```powershell
py -m pulse.behavior_cli train private/dataset.jsonl --holdout random-cohort-c --model private/model.json
py -m pulse.behavior_cli score private/model.json private/window.json
py -m pulse.desktop --model private/model.json
py -m unittest discover -s tests -v
```

Create the private directory beforehand. The training command refuses to overwrite an existing model. It prints holdout confusion counts, coverage, false-accept/reject rates and class-specific abstention rates; decided accuracy excludes abstentions. False-accept/reject rates use all windows of the respective label as denominator, so report abstention and coverage alongside them. Report participant-level performance separately; windows are correlated. No external dependencies are required for training; the Windows desktop requires v0.1 dependencies.

## Validation

Synthetic unit fixtures check separation, sparse windows, ambiguous cases, invalid data, model roundtrip, group splitting, and out-of-distribution abstention. A replay/mimicry fixture intentionally demonstrates false acceptance when a script shares the same aggregates as a human. Synthetic separability is not real-world performance. No real dataset, calibrated model, independent Windows validation or security audit is supplied. Do not use this model to ban players or gate accounts.

Before any pilot: gather consented data across hardware and accessibility conditions, freeze thresholds on a validation split, test on untouched participants/devices and novel script families, measure resource cost and uncertainty, and review privacy and misuse risks.
