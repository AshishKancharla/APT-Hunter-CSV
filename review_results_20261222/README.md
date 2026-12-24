# Verification outputs (2026-12-22)

This folder contains fresh local outputs produced from the current worktree. It is not committed. The full Windows-APT dataset was unavailable; only the ten checksum-verified period files listed below were used for the partial run. Do not interpret this subset as the full dataset.

## Environment

Repository virtual environment: `.venv\Scripts\python.exe`, Python 3.12.10, pandas 3.1.2, NumPy 2.5.5, scikit-learn 1.10.0. Model: `lib/ml/models/rf_model.joblib`, explicitly passed to the ML command.

## Sample commands and results

```powershell
.\.venv\Scripts\python.exe APT-Hunter.py -p Datasets\WindowsAPT2025\22-December.csv --csv -o sample_baseline_verified
.\.venv\Scripts\python.exe APT-Hunter.py -p Datasets\WindowsAPT2025\22-December.csv --csv -o sample_ml_rf_verified --ml --mlthreshold 0.6 --mlmodel (Resolve-Path lib\ml\models\rf_model.joblib).Path
```

Both exited 0. Each read 1,173 rows, routed 729, and produced 41 rule detections. ML selected Random Forest, scored 41, had 2 correlation hits, filtered 36 below threshold, and wrote 5 `Possible_APTs` rows. Workbooks and TimeSketch CSVs are in the corresponding directories.

## Partial 10-of-16 run

Readable checksum-verified input files:

- `01-03-December.csv`
- `03-04-December.csv`
- `04-07-December.csv`
- `07-10-December.csv`
- `10-December-P2.csv`
- `11-12-December.csv`
- `11-16-November.csv`
- `22-December.csv`
- `23-30-November.csv`
- `28-October-01-November.csv`

These were copied to a temporary staging directory outside the repo to ensure exactly those ten inputs were selected. `combined.csv` and the six unavailable period files were not used. Run completed with exit 0: 60,365 rows, 1,107 rule detections, Random Forest scorer, 1,107 predictions, 370 correlation hits, 26 below threshold, 1,081 flagged. A warning reported invalid/missing timestamps; temporal correlation deserves caution.

The evaluation command completed with exit 0:

```powershell
.\.venv\Scripts\python.exe eval\evaluate.py --timesketch review_results_20261222\partial_10of16_systemtime\partial_10of16_systemtime_TimeSketch.csv --manifest Datasets\WindowsAPT2025\scenario_manifest.csv --outdir review_results_20261222\evaluation_partial_systemtime
```

It reported 9 exact duplicate excess rows (1,107 total, 1,098 unique complete, max multiplicity 4). No deduplication was performed. Technique-set metrics are partial, scenario-level overlap diagnostics, not event-level correctness. Tagged-alert concentration ratio was 1.00x. Event-level precision/FPR are not computable from this corpus.

## Outputs

- `sample_baseline_verified/`: baseline workbook and TimeSketch CSV.
- `sample_ml_rf_verified/`: ML workbook and TimeSketch CSV.
- `partial_10of16_systemtime/`: partial dataset workbook and TimeSketch CSV.
- `evaluation_partial_systemtime_rerun/`: final evaluation summary and CSVs (exit 0).
- Other directories in this folder are exploratory/superseded attempts. Use only the four output directories documented above for current results.

