r"""
Focused unit tests for APT-Hunter-CSV audit, dataset loading, ML scoring,
and regression guards. Uses ONLY small clearly synthetic fixtures — never
claimed as real Windows-APT 2025 evidence.

Run:
    .\.venv\Scripts\python.exe -m unittest discover -s tests -v
"""
import os
import csv
import tempfile
import unittest

import pandas as pd

from lib.datasets.DatasetLoader import recognize, resolve_columns, to_rule_engine_csvs
from lib.CSVDetection import parse_datetime
from lib.ml.MLPredictor import load_model
from lib.ml.PossibleAPTReport import analyze


class TestDatasetLoaderSynthetic(unittest.TestCase):
    def _write_synthetic_wazuh_csv(self, path):
        # csv.writer quotes the Kibana timestamp containing a comma; the
        # previous hand-built fixture split that timestamp into two columns.
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "_index", "_source.data.win.system.eventID",
                "_source.data.win.system.channel",
                "_source.data.win.system.systemTime",
                "_source.data.win.system.message",
            ])
            writer.writerow([
                "win-apt", "4688", "Security",
                "Dec 1, 2024 @ 06:24:24.979",
                "A new process has been created: powershell.exe -enc AAAA",
            ])
            writer.writerow([
                "win-apt", "7045", "System", "2024-12-22T01:02:03.000Z",
                "A service was installed in the system.",
            ])

    def test_recognize_and_convert_bom_and_channels(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "synthetic_wazuh.csv")
            out = os.path.join(tmp, "converted")
            self._write_synthetic_wazuh_csv(src)

            adapter = recognize(src)
            self.assertIsNotNone(adapter, "Synthetic Wazuh CSV should be recognized")

            files_written, stats = to_rule_engine_csvs(src, out)
            self.assertEqual(set(files_written), {"security", "system"})
            self.assertEqual(stats["rows_read"], 2)
            self.assertEqual(stats["rows_written"], 2)
            self.assertEqual(stats["per_channel"], {"security": 1, "system": 1})
            with open(files_written["security"], encoding="utf-8", newline="") as f:
                security_rows = list(csv.reader(f))
            with open(files_written["system"], encoding="utf-8", newline="") as f:
                system_rows = list(csv.reader(f))
            self.assertEqual(security_rows[0][3], "4688")
            self.assertIn("powershell.exe -enc AAAA", security_rows[0][5])
            self.assertEqual(system_rows[0][3], "7045")
            self.assertIn("service was installed", system_rows[0][5].lower())

    def test_multiple_dataset_conversions_keep_distinct_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = os.path.join(tmp, "first.csv")
            second = os.path.join(tmp, "second.csv")
            output = os.path.join(tmp, "converted")
            self._write_synthetic_wazuh_csv(first)
            self._write_synthetic_wazuh_csv(second)

            first_files, _ = to_rule_engine_csvs(first, output)
            second_files, _ = to_rule_engine_csvs(second, output)

            self.assertNotEqual(first_files["security"], second_files["security"])
            for mapping in (first_files, second_files):
                with open(mapping["security"], encoding="utf-8", newline="") as f:
                    rows = list(csv.reader(f))
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0][3], "4688")
                self.assertIn("powershell.exe -enc AAAA", rows[0][5])

    def test_invalid_timestamp_fallback_is_windows_timestamp_safe(self):
        with self.assertWarns(RuntimeWarning):
            self.assertEqual(parse_datetime("").timestamp(), 0.0)
        with self.assertWarns(RuntimeWarning):
            self.assertEqual(parse_datetime("30:50.1").timestamp(), 0.0)

    def test_timestamp_resolution_prefers_system_time(self):
        resolved = resolve_columns([
            "_source.data.win.eventdata.utcTime",
            "_source.data.win.system.systemTime",
            "_source.@timestamp",
        ])
        self.assertEqual(resolved["timestamp"], "_source.data.win.system.systemTime")


class TestMLPredictorAndPipeline(unittest.TestCase):
    def test_model_loads_in_active_venv(self):
        model_path = "lib/ml/models/rf_model.joblib"
        if os.path.exists(model_path):
            bundle = load_model(model_path)
            self.assertIsNotNone(bundle, "Existing rf_model.joblib should load in active venv")

    def test_missing_model_falls_back_to_heuristic(self):
        df = pd.DataFrame([
            {
                "message": "[T1086] Powershell with Suspicious Argument",
                "datetime": "2024-12-22T01:02:03Z",
                "Detection Domain": "Powershell",
                "Severity": "Critical",
                "Event Description": "Suspicious PowerShell",
                "Event ID": "4104",
                "Original Event Log": "powershell.exe -EncodedCommand AAAA",
                "Computer Name": "HOST1",
                "Channel": "Powershell",
            }
        ])
        results, flagged, stats = analyze(
            df, model_path="nonexistent_model.joblib", threshold=0.6
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(stats.get("rule_detections"), 1)
        self.assertEqual(stats.get("predictions"), 1)
        self.assertIn("heuristic", str(results[0].notes).lower())

    def test_empty_dataframe_returns_empty_analysis(self):
        results, flagged, stats = analyze(
            pd.DataFrame(), model_path="nonexistent_model.joblib", threshold=0.6
        )
        self.assertEqual(results, [])
        self.assertEqual(flagged, [])
        self.assertEqual(stats["predictions"], 0)


if __name__ == "__main__":
    unittest.main()
