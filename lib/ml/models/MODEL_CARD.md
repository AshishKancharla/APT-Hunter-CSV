# Model Card: `rf_model.joblib`

## Intended use

This Random Forest is an experimental prioritization component for events that
have already passed APT-Hunter's rule engine. It is not an independent detector
over all raw Windows events and is not validated for production security
decisions.

## Current worktree artifact

- Estimator: `RandomForestClassifier`, 5 trees, classes `0` and `1`.
- Feature schema: 38 features, version `2.0` (stored in the joblib bundle).
- Training source used to create the current local artifact:
  `Samples/Sample_TimeSketch.csv`.
- Label construction: severity bootstrap; `Critical` and `High` map to `1`,
  while other severities map to `0`. These labels encode rule severity and are
  not independent APT ground truth.
- Reproduction command used:

  ```powershell
  .\.venv\Scripts\python.exe -m lib.ml.MLTrainer Samples/Sample_TimeSketch.csv --bootstrap --out lib/ml/models/rf_model.joblib --estimators 5
  ```

- The sample contains 891 rows: 503 bootstrap-positive and 388
  bootstrap-negative rows. The trainer's stratified holdout evaluates agreement
  with these derived labels only. Its score must not be interpreted as APT
  detection accuracy, event-level precision, recall, or false-positive rate.
- The artifact is tracked in Git history; its training provenance before the
  current worktree regeneration cannot be independently established from the
  prior binary alone. The current file is a local modified worktree artifact
  and has not been committed.

## Limitations

- Severity-derived labels are circular with the rule engine's severity signal.
- No benign labelled corpus or independent event-level ground truth was used.
- Scores are not calibrated probabilities.
- Model performance and generalization to other hosts, environments, or attack
  scenarios are not established.
- The model's intended input is the existing rule-hit feature distribution;
  applying it to arbitrary raw events is unsupported.
- Loading serialized scikit-learn models across versions may be incompatible.
  The locally verified environment used Python 3.12.10 and scikit-learn 1.10.0.

## Safe interpretation

Use model scores only to prioritize already-detected events for analyst review.
The deterministic heuristic fallback is a separate scoring path and must be
identified as such in run output. Neither path authorizes automatic mitigation.

## Needed before stronger claims

Independent benign and attack event labels, scenario/group-aware train/test
separation, model and threshold selection performed without test leakage,
calibration analysis, and reproducible held-out evaluation are required before
claiming event-level detection capability.
