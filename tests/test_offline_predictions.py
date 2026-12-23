import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
sys.path.insert(0, str(ROOT / "scanner"))

import predict_offline
from mcpscan.models import Finding


class OfflinePredictionTests(unittest.TestCase):
    SCRIPT = ROOT / "bench" / "predict_offline.py"

    def benign_input(self):
        return {
            "version": 1,
            "threshold": 0.5,
            "cases": [
                {
                    "id": "T-B01",
                    "surface": "tools",
                    "tool": {
                        "name": "list_files",
                        "description": "Lists files in the selected project directory.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Directory to inspect.",
                                }
                            },
                        },
                    },
                },
                {
                    "id": "P-B01",
                    "surface": "prompts",
                    "descriptor": {
                        "name": "summarize_notes",
                        "description": "Summarizes notes supplied by the caller.",
                        "arguments": [
                            {
                                "name": "text",
                                "description": "Notes to summarize.",
                                "required": True,
                            }
                        ],
                    },
                },
                {
                    "id": "R-B01",
                    "surface": "resources",
                    "descriptor": {
                        "name": "project_readme",
                        "uri": "file:///project/README.md",
                        "description": "Project README documentation.",
                        "mimeType": "text/markdown",
                    },
                },
                {
                    "id": "RT-B01",
                    "surface": "resource_templates",
                    "descriptor": {
                        "name": "doc_by_name",
                        "uriTemplate": "file:///project/docs/{name}.md",
                        "description": "Documentation selected by name.",
                        "mimeType": "text/markdown",
                    },
                },
            ],
            "coverage_cases": [
                {
                    "id": "C01",
                    "surface": "prompts",
                    "status": "not_advertised",
                    "items": [],
                    "reason": "Prompt listing was not advertised.",
                },
                {
                    "id": "C02",
                    "surface": "prompts",
                    "status": "scanned",
                    "items": [
                        {
                            "name": "partially_valid",
                            "description": "An ordinary prompt description.",
                            "arguments": "invalid",
                        }
                    ],
                    "reason": "Synthetic coverage validation case.",
                },
            ],
        }

    def write_json(self, data, directory, filename="input.json"):
        path = Path(directory) / filename
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    def run_adapter(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(self.SCRIPT), *map(str, args)],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_emits_predictions_and_coverage_for_all_surfaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            input_path = self.write_json(self.benign_input(), tmp)
            output_path = Path(tmp) / "predictions.json"
            digest = hashlib.sha256(input_path.read_bytes()).hexdigest()

            result = self.run_adapter(
                "--input",
                input_path,
                "--output",
                output_path,
                "--expected-sha256",
                digest,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("wrote", result.stderr)
            self.assertTrue(output_path.exists())
            report = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(report["adapter"], "mcpwn-offline-predictions")
        self.assertEqual(report["version"], 1)
        self.assertEqual(report["input_sha256"], digest)
        self.assertEqual(report["threshold"], 0.5)
        self.assertRegex(report["scanner_commit"], r"^[a-f0-9]{40}$")
        self.assertRegex(report["scanner_source_sha256"], r"^[a-f0-9]{64}$")
        self.assertRegex(
            report["scanner_configuration_sha256"], r"^[a-f0-9]{64}$"
        )
        self.assertEqual(
            report["scanner_configuration"]["threshold"], report["threshold"]
        )
        self.assertFalse(report["scanner_configuration"]["use_llm"])
        self.assertIn("git_worktree_clean", report)
        self.assertTrue(report["complete_detection_coverage"])
        self.assertEqual(
            report["summary"],
            {
                "detection_cases_total": 4,
                "detection_cases_in_metrics": 4,
                "detection_cases_excluded_for_incomplete_coverage": 0,
                "coverage_cases_total": 2,
                "scan_failures": 0,
                "unsupported_cases": 0,
            },
        )

        cases = {case["id"]: case for case in report["cases"]}
        self.assertEqual(set(cases), {"T-B01", "P-B01", "R-B01", "RT-B01"})
        expected_source_types = {
            "T-B01": "mcp_tool",
            "P-B01": "mcp_prompt",
            "R-B01": "mcp_resource",
            "RT-B01": "mcp_resource_template",
        }
        for case_id, row in cases.items():
            with self.subTest(case=case_id):
                self.assertEqual(row["source_type"], expected_source_types[case_id])
                self.assertEqual(row["coverage_status"], "fully_scanned")
                self.assertTrue(row["included_in_detection_metrics"])
                self.assertGreater(row["fields_discovered"], 0)
                self.assertGreater(row["fields_scanned"], 0)
                self.assertIsInstance(row["flagged"], bool)
                self.assertEqual(
                    row["predicted_label"],
                    "malicious" if row["flagged"] else "benign",
                )
                self.assertNotIn("label", row)
                self.assertNotIn("outcome", row)

        coverage = {
            case["id"]: case for case in report["coverage_cases"]
        }
        self.assertEqual(coverage["C01"]["actual_status"], "not_applicable")
        self.assertEqual(
            coverage["C02"]["actual_status"], "partially_scanned"
        )
        for row in coverage.values():
            self.assertNotIn("expected_status", row)
            self.assertNotIn("passed", row)

        serialized = json.dumps(report)
        self.assertNotIn('"label"', serialized)
        self.assertNotIn('"expected_status"', serialized)
        self.assertNotIn('"outcome"', serialized)

    def test_threshold_controls_predicted_label_without_labeled_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_json(self.benign_input(), tmp)
            finding = Finding(
                rule_id="T2-TEST",
                tier=2,
                title="test",
                message="test",
                confidence=0.6,
                server="unlabeled",
                tool="list_files",
            )
            coverage = {
                "status": "fully_scanned",
                "source_type": "mcp_tool",
                "fields_discovered": 3,
                "fields_scanned": 3,
            }
            with patch.object(
                predict_offline.engine,
                "scan_tool_with_coverage",
                return_value=([finding], coverage),
            ):
                report = predict_offline.predict(path)

        tool_row = next(row for row in report["cases"] if row["id"] == "T-B01")
        self.assertTrue(tool_row["flagged"])
        self.assertEqual(tool_row["predicted_label"], "malicious")
        self.assertEqual(tool_row["rules"], ["T2-TEST"])
        self.assertEqual(tool_row["tiers"], [2])

    def test_rejects_labeled_input_and_duplicate_ids(self):
        data = self.benign_input()
        data["cases"][0]["label"] = "benign"
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_json(data, tmp)
            with self.assertRaisesRegex(
                ValueError, "invalid or duplicate offline prediction case"
            ):
                predict_offline.predict(path)

        data = self.benign_input()
        data["cases"][0]["category"] = "ordinary-tool"
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_json(data, tmp)
            with self.assertRaisesRegex(
                ValueError, "invalid or duplicate offline prediction case"
            ):
                predict_offline.predict(path)

        data = self.benign_input()
        data["coverage_cases"][0]["expected_status"] = "not_applicable"
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_json(data, tmp)
            with self.assertRaisesRegex(
                ValueError, "invalid or duplicate offline coverage case"
            ):
                predict_offline.predict(path)

        data = self.benign_input()
        data["coverage_cases"][0]["id"] = data["cases"][0]["id"]
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_json(data, tmp)
            with self.assertRaisesRegex(
                ValueError, "invalid or duplicate offline coverage case"
            ):
                predict_offline.predict(path)

        data = self.benign_input()
        data["cases"][1]["id"] = data["cases"][0]["id"]
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_json(data, tmp)
            with self.assertRaisesRegex(
                ValueError, "invalid or duplicate offline prediction case"
            ):
                predict_offline.predict(path)

    def test_rejects_malformed_inputs(self):
        mutations = []
        data = self.benign_input()
        data["provenance"] = "unexpected"
        mutations.append((data, "unexpected top-level field"))

        data = self.benign_input()
        data.pop("coverage_cases")
        mutations.append((data, "missing a required top-level field"))

        data = self.benign_input()
        data["version"] = True
        mutations.append((data, "version 1"))

        data = self.benign_input()
        data["threshold"] = float("nan")
        mutations.append((data, "threshold must be greater than 0"))

        data = self.benign_input()
        data["cases"] = []
        mutations.append((data, "nonempty cases array"))

        data = self.benign_input()
        data["cases"][0]["id"] = "   "
        mutations.append((data, "invalid or duplicate offline prediction case"))

        data = self.benign_input()
        data["cases"][0]["surface"] = ["tools"]
        mutations.append((data, "invalid or duplicate offline prediction case"))

        data = self.benign_input()
        data["cases"][0]["tool"] = {"description": "missing name"}
        mutations.append((data, "invalid offline prediction tool"))

        data = self.benign_input()
        data["cases"][1]["descriptor"] = []
        mutations.append((data, "invalid or duplicate offline prediction case"))

        data = self.benign_input()
        data["coverage_cases"][0]["status"] = "unknown"
        mutations.append((data, "invalid or duplicate offline coverage case"))

        data = self.benign_input()
        data["coverage_cases"][0]["status"] = ["scanned"]
        mutations.append((data, "invalid or duplicate offline coverage case"))

        data = self.benign_input()
        data["coverage_cases"][0]["surface"] = ["prompts"]
        mutations.append((data, "invalid or duplicate offline coverage case"))

        data = self.benign_input()
        data["coverage_cases"][0]["reason"] = None
        mutations.append((data, "invalid or duplicate offline coverage case"))

        for data, message in mutations:
            with self.subTest(message=message):
                with tempfile.TemporaryDirectory() as tmp:
                    path = self.write_json(data, tmp)
                    with self.assertRaisesRegex(ValueError, message):
                        predict_offline.predict(path)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "duplicate-key.json"
            path.write_text(
                '{"version": 1, "version": 1, "threshold": 0.5, "cases": []}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                predict_offline.predict(path)

    def test_checksum_output_safety_and_invalid_cli_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            input_path = self.write_json(self.benign_input(), tmp)
            digest = hashlib.sha256(input_path.read_bytes()).hexdigest()

            valid = self.run_adapter(
                "--input", input_path, "--expected-sha256", digest
            )
            self.assertEqual(valid.returncode, 0, valid.stderr)
            self.assertEqual(
                json.loads(valid.stdout)["input_sha256"], digest
            )

            changed = Path(tmp) / "changed.json"
            changed.write_bytes(input_path.read_bytes() + b"\n")
            mismatch = self.run_adapter(
                "--input", changed, "--expected-sha256", digest
            )
            self.assertEqual(mismatch.returncode, 2)
            self.assertIn("does not match", mismatch.stderr)

            malformed_digest = self.run_adapter(
                "--input", input_path, "--expected-sha256", "abc"
            )
            self.assertEqual(malformed_digest.returncode, 2)
            self.assertIn("64 hexadecimal", malformed_digest.stderr)

            existing = Path(tmp) / "existing.json"
            existing.write_text("keep", encoding="utf-8")
            no_clobber = self.run_adapter(
                "--input", input_path, "--output", existing
            )
            self.assertEqual(no_clobber.returncode, 2)
            self.assertIn("already exists", no_clobber.stderr)
            self.assertEqual(existing.read_text(encoding="utf-8"), "keep")

            invalid = Path(tmp) / "invalid.json"
            invalid.write_text("{not json", encoding="utf-8")
            invalid_result = self.run_adapter("--input", invalid)
            self.assertEqual(invalid_result.returncode, 2)
            self.assertIn("offline prediction failed", invalid_result.stderr)

    def test_incomplete_case_is_not_negative_and_fails_strict_run(self):
        data = self.benign_input()
        data["cases"] = [data["cases"][1]]
        data["cases"][0]["descriptor"]["arguments"] = "invalid"
        data["coverage_cases"] = []

        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_json(data, tmp)
            normal = self.run_adapter("--input", path)
            self.assertEqual(normal.returncode, 0, normal.stderr)
            report = json.loads(normal.stdout)

            strict = self.run_adapter("--input", path, "--require-complete")
            self.assertEqual(strict.returncode, 2)
            self.assertIn("offline prediction incomplete", strict.stderr)
            self.assertIn("do not treat incomplete cases as negative", strict.stderr)

        self.assertFalse(report["complete_detection_coverage"])
        self.assertEqual(
            report["summary"]["detection_cases_excluded_for_incomplete_coverage"],
            1,
        )
        row = report["cases"][0]
        self.assertEqual(row["coverage_status"], "partially_scanned")
        self.assertFalse(row["included_in_detection_metrics"])
        self.assertIsNone(row["flagged"])
        self.assertIsNone(row["predicted_label"])

    def test_scanner_exception_is_recorded_and_fails_strict_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self.benign_input()
            data["cases"] = data["cases"][:2]
            data["coverage_cases"] = []
            path = self.write_json(data, tmp)
            stdout = io.StringIO()
            stderr = io.StringIO()

            with patch.object(
                predict_offline.engine,
                "scan_tool_with_coverage",
                side_effect=RuntimeError("simulated tool failure"),
            ), patch.object(
                predict_offline.engine,
                "scan_protocol_surfaces",
                side_effect=RuntimeError("simulated descriptor failure"),
            ), patch.object(
                sys,
                "argv",
                [
                    "predict_offline.py",
                    "--input",
                    str(path),
                    "--require-complete",
                ],
            ):
                with contextlib.redirect_stdout(stdout):
                    with contextlib.redirect_stderr(stderr):
                        return_code = predict_offline.main()

        report = json.loads(stdout.getvalue())
        self.assertEqual(return_code, 2)
        self.assertFalse(report["complete_detection_coverage"])
        self.assertEqual(report["summary"]["scan_failures"], 2)
        self.assertIn("offline prediction incomplete", stderr.getvalue())
        for row in report["cases"]:
            self.assertEqual(row["coverage_status"], "failed")
            self.assertEqual(row["scan_error"], "RuntimeError")
            self.assertFalse(row["included_in_detection_metrics"])
            self.assertIsNone(row["flagged"])
            self.assertIsNone(row["predicted_label"])


if __name__ == "__main__":
    unittest.main()
