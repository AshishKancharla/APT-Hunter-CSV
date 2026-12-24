<p align="center">
    <a href="https://github.com/ahmedkhlief/APT-Hunter/releases"><img src="https://img.shields.io/github/v/release/ahmedkhlief/APT-Hunter?color=blue&label=Stable%20Version&style=flat""/></a>
    <a href="https://github.com/ahmedkhlief/APT-Hunter/releases"><img src="https://img.shields.io/github/downloads/ahmedkhlief/APT-Hunter/total?style=flat&label=GitHub Downloads&color=blue"/></a>
    <a href="https://github.com/ahmedkhlief/APT-Hunter/stargazers"><img src="https://img.shields.io/github/stars/ahmedkhlief/APT-Hunter?style=flat&label=GitHub Stars"/></a>
    <a href="https://github.com/ahmedkhlief/APT-Hunter/graphs/contributors"><img src="https://img.shields.io/github/contributors/ahmedkhlief/APT-Hunter?label=Contributors&color=blue&style=flat"/></a>

</p>

# Enhanced APT-Hunter (Research Project)

This repository is a research extension of the original [APT-Hunter](https://github.com/ahmedkhlief/APT-Hunter) threat-hunting tool (GPL-3.0 license and original attribution preserved below).

> **Audit & Scientific Status:** See [AUDIT_AND_EVIDENCE_LEDGER.md](AUDIT_AND_EVIDENCE_LEDGER.md) for the evidence ledger, historical count discrepancy, and model-provenance notes.

> **Reproducibility status (2026-12-22):** The single-day `22-December.csv` sample is runnable. Full Windows-APT 2025 evaluation is currently blocked: only 10 of 16 period CSVs are ordinarily readable on this machine, while six period files and `combined.csv` are unavailable after Windows Defender detections. Historical full-dataset counts are not current reproducible results. Do not bypass Defender or combine period files with `combined.csv`.

## Inherited vs Added

| Component | Origin | Notes |
|---|---|---|
| Core EVTX/CSV rule engine, Sigma/hunt modes, Excel & TimeSketch reporting | **Original APT-Hunter** | Preserved; default runs without `--ml` keep original behavior |
| `DatasetLoader` for flattened Wazuh/Elasticsearch CSV exports (BOM, 377 cols, chunked) | **Added** | Routes Windows-APT 2025 CSVs into native per-channel format |
| Robustness fixes in `lib/CSVDetection.py` (`_safe_compile`, `SafeList`, Kibana timestamp parsing) | **Added** | Prevents `IndexError` / `ParserError` worker crashes |
| Temporal correlation, feature extraction, ML/heuristic prioritization (`--ml`) | **Added** | Consumes **only** rule-engine detections (`allresults`) |
| Offline MITRE ATT&CK mapping & advisory Decision Support | **Added** | Outputs `Possible_APTs` worksheet and `ML SUMMARY` block |
| Evaluation harness (`eval/evaluate.py`) & methodology notes | **Added** | Scenario-level ATT&CK overlap & triage funnel only |

## Architecture / Data Flow

```mermaid
flowchart TD
    A["Windows Event CSVs / Wazuh Exports"] --> B["DatasetLoader (BOM-aware, chunked)"]
    B --> C["APT-Hunter Rule Engine (original rules + robustness shims)"]
    C --> D["allresults (rule-engine detections)"]
    D --> E["Standard Excel Sheets + TimeSketch CSV (default)"]
    D -->|--ml only| F["FeatureExtractor + CorrelationEngine"]
    F --> G["MLPredictor (RandomForest bootstrap OR heuristic fallback)"]
    G --> H["MitreMapper + Advisory DecisionSupport"]
    H --> I["Possible_APTs Sheet + ML SUMMARY"]
```

> **Key limitation:** The ML stage **only sees events already selected by the rule engine**. It prioritizes alerts; it does not independently scan raw logs for novel attacks.

## Quick Start

```bash
# Install dependencies (Python 3.10–3.12 recommended)
python -m pip install -r requirements.txt

# 1. Baseline / original workflow (no ML, no Possible_APTs sheet)
python APT-Hunter.py -p wineventlog --csv -o BaselineRun

# 2. Enhanced workflow (adds Possible_APTs + ML SUMMARY)
python APT-Hunter.py -p Datasets/WindowsAPT2025/22-December.csv --csv -o EnhancedRun --ml --mlthreshold 0.6 --mlmodel lib/ml/models/rf_model.joblib
```

For ML training, fallback heuristic details, and `lib/mlconfig.py` settings, see [README_ML.md](README_ML.md).

## Evaluation Summary & Scientific Limitations

- **Dataset:** Windows-APT 2025 (CC BY 4.0; Mozaffari et al., 2025, `doi: 10.17632/b8fmtzvpy8.3`). Scenario-level ATT&CK metadata is available (`scenario_manifest.csv`, 36 scenarios, 120 base / 230 full techniques), but **no per-event attack/benign labels and no benign class**.
- **Not computable:** Event-level accuracy, precision, recall, and FPR are **not** computed from Windows-APT 2025.
- **Model provenance:** `lib/ml/models/rf_model.joblib` is tracked by Git in the current repository history. The current worktree copy is a five-tree Random Forest retrained with severity-bootstrap labels (weak labels), not ground-truth trained or fine-tuned. See [the model card](lib/ml/models/MODEL_CARD.md); treat scores as experimental.
- **Discrepancy flagged:** `ROBUSTNESS_VALIDATION.md` reports `936` detections / `9` flagged alerts, whereas `eval_results/summary.txt` reports `15,912` / `153` (exact 17× ratio, indicating duplicate rows in the evaluated CSV). See [AUDIT_AND_EVIDENCE_LEDGER.md](AUDIT_AND_EVIDENCE_LEDGER.md).

## Future Integration Readiness (Proposed — Not Implemented)

A future project (*EventPulse*, not yet created or implemented) may consume sanitized alert outputs from APT-Hunter-CSV. **No HTTP streaming or backend client is implemented here.** A proposed v1 JSON export contract could include:

- `schema_version` (e.g. `"1.0"`), `run_id`, `generated_at_utc`
- `engine_mode` (`"rule_only"`, `"heuristic"`, or `"rf_bootstrap"`)
- `event_id`, `timestamp_utc`, `channel`, `rule_name`, `severity`
- `mitre_techniques` (list), `suspicion_score`, `risk_band`, `advisory_summary`

*Privacy note:* Exclude raw command lines, full event messages, usernames, and hostnames unless explicitly sanitized and consented to.

## Original Project

This work is based on the original APT-Hunter project.

The original license (GPL-3.0) is preserved.

The original README is retained below.

# APT-Hunter

APT-Hunter is Threat Hunting tool for windows event logs which made by purple team mindset to detect APT movements hidden in the sea of windows event logs to decrease the time to uncover suspicious activity . APT-Hunter use pre-defined detection rules and focus on statistics to uncover abnormalities which is very effective in compromise assessment . the output produced with timeline that can be analyzed directly from Excel , Timeline Explorer , Timesketch , etc...

Full information about the tool and how its used in this article : [introducing-apt-hunter-threat-hunting-tool-using-windows-event-log](https://shells.systems/introducing-apt-hunter-threat-hunting-tool-via-windows-event-log/)

New Release Info : [APT-HUNTER V3.0 : Rebuilt with Multiprocessing and new cool features](https://shells.systems/apt-hunter-v3-0-rebuilt-with-multiprocessing-and-new-cool-features/)


# Author

Twitter : [@ahmed_khlief](https://twitter.com/ahmed_khlief)

Linkedin : [Ahmed Khlief](https://www.linkedin.com/in/ahmed-khlief-499321a7)

# Donwload APT-Hunter :

Download the latest stable version of APT-Hunter with compiled binaries from [Releases](https://github.com/ahmedkhlief/APT-Hunter/releases) page.

# How to Use APT-Hunter

APT-Hunter built using python3 so in order to use the tool you need to install the required libraries.

`python3 -m pip install -r requirements.txt`

APT-Hunter is easy to use you just use the argument -h to print help to see the options needed .

` python3 APT-Hunter.py -h`

![APT-Hunter Help](screenshots/APTHunter-Help.png)

![APT-Hunter Analyzing with all report ](screenshots/APTHunter-Allreport.png)

![APT-Hunter commandline output ](screenshots/APTHunter-output.png)

![APT-Hunter Excel Output ](screenshots/APTHunter-Excel.png)

![APT-Hunter CSV Output with Time Sketch](screenshots/APTHunter-Timeline-Explorer.png)


# Exmaples :

Analyzing EVTX files , you can provide directory containing the logs or single file , APT hunter will detect the type of logs .

`python3 APT-Hunter.py    -p /opt/wineventlogs/ -o Project1 -allreport`

Adding time frame to focus on specific timeline :

`python3 APT-Hunter.py    -p /opt/wineventlogs/ -o Project1 -allreport -start 2022-04-03 -end 2022-04-05T20:56`

Hunting using String or regex :

`python3 APT-Hunter.py  -hunt "psexec" -p /opt/wineventlogs/ -o Project2`

`python3 APT-Hunter.py  -huntfile "(psexec|psexesvc)" -p /opt/wineventlogs/ -o Project2`

hunting using file that contain list of regex :

`python3 APT-Hunter.py  -huntfile "huntfile.txt)" -p /opt/wineventlogs/ -o Project2`

Hunting using sigma rules :

`python3 APT-Hunter.py -sigma -rules rules.json -p /opt/wineventlogs/ -o Project2`

Getting Latest sigma rules converted for APT-Hunter ( output will be a file with name rules.json that contain the rules from Sigma repository [Sigma](https://github.com/SigmaHQ/sigma)  ):

Get_Latest_Sigma_Rules.sh

# Output Samples


![APT-Hunter CSV Output](Samples/Sample_TimeSketch.csv) : This CSV file you can upload it to timesketch in order to have timeline analysis that will help you see the full picture of the attack .

![APT-Hunter Excel Output](Samples/Sample_Report.xlsx) : this excel sheet will include all the events detected from every windows logs provided to APT-Hunter.

![APT-Hunter Success and Failed logon Report ](Samples/Sample_Logon_Events.csv) : ALl logon events with parsed fields (Date, User , Source IP , Logon Process , Workstation Name , Logon Type , Device Name , Original Log ) as columns.

![APT-Hunter Process Execution Report ](Samples/Sample_Process_Execution_Events.csv) : all process execution captured from the event logs.

![APT-Hunter Object Access Report ](Samples/Sample_Object_Access_Events.csv) : all object access captured from Event (4663) .

![APT-Hunter Collected SID Report ](Samples/Sample_Collected-SIDS.csv) : Collected Users with their SID list to help you in the investigation.

![APT-Hunter EventID Frequency Report ](Samples/EventID_Frequency_Analysis.xls) : EventID frequency analysis report.




# Credits :

I would like to thank [Joe Maccry](https://www.linkedin.com/in/joemccray/) for his amazing contribution in Sysmon use cases ( more than 100 use cases added by Joe )
