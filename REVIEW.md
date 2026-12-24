# Handoff review · 24 December 2026

## Reproduction blockers

The archive lacks lib/datasets. Test discovery stops on the DatasetLoader import. Restore the tracked source from the author and repeat the seven tests from a clean checkout. The archive contains rf_model.joblib, excluded here by the project ignore rule. Verify model provenance before loading it. Check which scorer ran before comparing results.

## Findings to reproduce and fix

- Five failed logins by Alice followed by Bob signing in on the same host triggered a correlation. Require matching accounts for this rule. Separate host-wide activity and exclude unidentified hosts from cross-event joins.
- Direct correlation with only a datetime column failed. Parse timestamps per row and exclude invalid times from sequence matching.
- The positive-class selector chooses index zero for a benign-only model. Require both expected labels, validate feature versions and reject nonfinite thresholds or values outside [0, 1].
- Check worker exit codes and identify incomplete reports. Restrict joblib loading to trusted artifacts and disable automatic formula conversion for log text in Excel.
- Severity supplies both bootstrap labels and an input feature. The trainer can evaluate on training rows. Split independent scenarios before extracting context and skip holdout metrics when insufficient data exists.

## Interpretation

The teammate's partial run retained 1,081 of 1,107 detections at 0.60, reducing review volume by 2.35%. Nine excess duplicate rows require investigation. The historical 17-fold duplication remains unexplained. Scenario overlap cannot establish event-level accuracy. Treat scores as triage signals and mitigation as advisory.
