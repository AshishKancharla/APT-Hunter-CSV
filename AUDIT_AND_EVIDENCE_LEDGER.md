# APT-Hunter-CSV: Current Audit and Evidence Ledger

Updated: 2026-12-22. This ledger describes the current uncommitted worktree and the artifacts under `review_results_20261222/`. Historical claims are preserved in their original documents but must not be presented as current verified full-dataset results.

## Repository state

- Repository: `APT-Hunter-CSV`, branch `main`, base revision `f2dc755`.
- Worktree contains uncommitted source, documentation, model, test, and output changes. Nothing was staged, committed, pushed, deployed, or transmitted.
- Critical clean-checkout defect found and corrected locally: `.gitignore` used unanchored `Datasets/`, which also ignored `lib/datasets/` on Windows. It is now `/Datasets/`. `lib/datasets/` is visible as untracked source; until a later commit includes it, a clean GitHub checkout still will not contain this package.
- Dataset conversion now writes each source CSV into a unique subdirectory, preventing subsequent conversions from overwriting earlier per-channel files. This directly addresses a code path that could cause the same final conversion to be read repeatedly when aggregating multiple inputs. The exact historical 17x run command was not available, so the old count's precise invocation is not independently proven; the exact multiplicity and likely overlapping-input explanation remain verified, while causal attribution is strongly supported by the converter behavior and regression test.

## Current verified environment and checks

Use the repository venv explicitly: `.venv\Scripts\python.exe` (Python 3.12.10; pandas 3.1.2; NumPy 2.5.5; scikit-learn 1.10.0; joblib 1.6.0; XlsxWriter 3.3.7). Matplotlib is absent; `eval/evaluate.py` supports evaluation without plotting and emits CSV/text summaries.

- Syntax compile with SyntaxWarning treated as errors: passed for `APT-Hunter.py`, `eval/evaluate.py`, `tests/test_audit_checks.py`, `lib/datasets/DatasetLoader.py`, `lib/ml/PossibleAPTReport.py`, and `lib/CSVDetection.py`.
- Unit tests: 7 passed. The former 2-row converter test had a malformed hand-built CSV timestamp containing a comma; `csv.writer` now quotes it correctly. Assertions verify recognized channels, exact row counts, and output contents. A second regression test verifies conversions do not overwrite each other.
- Timestamp parser now uses a UTC-aware epoch fallback on Windows and emits a RuntimeWarning for invalid timestamps. Column selection prefers Windows `system.systemTime` over Kibana event-data fragments/ingestion timestamps. Missing or malformed source times remain a data-quality limitation and can weaken temporal correlation.
- Evaluation duplicate warning counts exact complete rows, excess rows, and maximum multiplicity; it does not deduplicate input.

## Verified runs

### Single-day sample
Input: `Datasets/WindowsAPT2025/22-December.csv` (1,173 raw rows).

- Baseline: successful; 729 rows routed to security/sysmon/system and 41 rule detections. Report and TimeSketch output are in `review_results_20261222/sample_baseline_verified/`.
- ML: successful; same 1,173 raw / 729 routed / 41 detections; Random Forest selected (explicit model path), 41 scored, 2 correlation hits, 36 below 0.60 threshold, 5 written to `Possible_APTs`. Report and TimeSketch output are in `review_results_20261222/sample_ml_rf_verified/`.
- Output workbook sheets and run commands/statuses are recorded in `review_results_20261222/README.md`.

### Partial Windows-APT run
The full dataset could not be run. The ten readable period files were staged from the repository dataset folder under the system temporary directory and processed once each; no combined file was included. Exact names and command are in `review_results_20261222/README.md`.

- Scope: 10 of 16 period files; 60,365 rows.
- 1,107 rule detections; Random Forest scored 1,107; 370 correlation hits; 26 below threshold 0.60; 1,081 flagged.
- Output: `review_results_20261222/partial_10of16_systemtime/`.
- Evaluation completed with exit 0 at `review_results_20261222/evaluation_partial_systemtime_rerun/`. It warns of 9 exact duplicate excess rows (1,107 rows, 1,098 distinct complete rows, maximum multiplicity 4). These may be legitimate repeated detections; no automatic deduplication was performed.
- Scenario-level technique-set overlap diagnostics: baseline P=.714, R=.042, F1=.079; enhanced P=.778, R=.058, F1=.109 against the full 120-technique manifest. This partial 10-file run and coarse set-overlap are descriptive diagnostics only, not event-level detection correctness or representative full-corpus performance.
- Flagged technique-tag concentration ratio is 1.00x (404/1081 vs 0.372 base rate), so this run does not demonstrate meaningful ML prioritization lift.
- The run reported missing/unparseable timestamps. Temporal correlation results must be treated cautiously; a technically successful process exit is not proof of complete temporal data quality.

### Historical 17x discrepancy
`FullValidation2_TimeSketch.csv` has 15,912 rows, 923 distinct exact rows, and 14,989 duplicate excess; multiplicities are 17 for 912 rows, 34 for 9, and 51 for 2. This equals 936 underlying distinct detection rows repeated across 17 copies. The dataset comprised 16 period files plus a combined file, so overlapping input selection is a plausible explanation. The converter's shared-output overwrite behavior was also fixed. Because the original command log is unavailable, do not claim the historical invocation is proven. Existing 936/9 and 15,912/153 full-run claims are historical and superseded for current-result claims.

## Data availability

Ordinary access currently finds 10/16 period files readable: `01-03-December.csv`, `03-04-December.csv`, `04-07-December.csv`, `07-10-December.csv`, `10-December-P2.csv`, `11-12-December.csv`, `11-16-November.csv`, `22-December.csv`, `23-30-November.csv`, `28-October-01-November.csv`. Checksums match the provided checksum file. Six period files and `combined.csv` are absent or blocked; Windows Defender Protection History reported `Trojan:VBS/Boxter.HAB!MTB` and `Trojan:Win32/AggBITSAbuse.A`. These are not declared false positives. No bypass, exclusion, or evasion was attempted. Therefore no clean full-dataset result is available.

## Model and scientific claim status

- `lib/ml/models/rf_model.joblib` is tracked in repository history and locally modified. Current artifact loads as a five-estimator RandomForest bundle with 38 features, feature schema 2.0, under scikit-learn 1.10.0.
- Current worktree model was severity-bootstrap trained from `Samples/Sample_TimeSketch.csv` (891 rows; 503 High/Critical positive and 388 other severity negative). This is weak-label provenance, not independent APT ground truth, fine-tuning, or evidence of generalization. See `lib/ml/models/MODEL_CARD.md`. Do not treat bootstrap scores as calibrated probabilities.
- ML only prioritizes rule-engine detections. It does not scan every raw event or independently detect novel activity.
- Verified: source package exists locally; converter routing and two-file isolation pass synthetic tests; sample baseline and explicit Random Forest integration runs pass; partial 10-file pipeline/evaluator exit successfully.
- Partially supported: scenario-level technique-set overlap in the partial run; historical duplication likely came from overlapping inputs/converter output reuse; temporal correlation on incomplete timestamps.
- Unsupported/withdrawn: event-level accuracy, precision, recall, F1, or false-positive rate; validated benign-vs-attack classification; claims that current RF is ground-truth trained/fine-tuned; claims of raw-event novelty detection; historical full-run counts as current reproducible results.
- Required for event-level precision/FPR claims: an independently labelled benign + attack Windows telemetry corpus with event-level labels and a leakage-safe, scenario/campaign-grouped evaluation split.

## Dataset citation

Mozaffari, M.; Yazdinejad, A.; Dehghantanha, A. (2025). *Windows-APT 2025: A Dataset of Attack Scenarios Inspired by Advanced Persistent Threats on Windows Systems*. Mendeley Data, V3, DOI `10.17632/b8fmtzvpy8.3`, CC BY 4.0. Available scenario-level ATT&CK metadata is not per-event ground truth.

