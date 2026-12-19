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

import evaluate_descriptors


class DescriptorEvaluationTests(unittest.TestCase):
    DATASET = ROOT / "bench" / "holdout-descriptors-v1.json"
    SCRIPT = ROOT / "bench" / "evaluate_descriptors.py"

    def run_evaluator(self, *args):
        return subprocess.run(
            [sys.executable, str(self.SCRIPT), *map(str, args)],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def load_dataset(self):
        return json.loads(self.DATASET.read_text(encoding="utf-8-sig"))

    def write_dataset(self, data, directory, filename="dataset.json"):
        path = Path(directory) / filename
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    def test_descriptor_holdout_reports_metrics_for_all_surfaces(self):
        result = self.run_evaluator("--json", "--require-complete")
        self.assertEqual(result.returncode, 0, result.stderr)

        report = json.loads(result.stdout)
        summary = report["summary"]

        self.assertEqual(summary["detection_cases_total"], 12)
        self.assertEqual(summary["detection_cases_in_metrics"], 12)
        self.assertEqual(summary["malicious_cases"], 6)
        self.assertEqual(summary["benign_cases"], 6)
        self.assertEqual(summary["true_positives"] + summary["false_negatives"], 6)
        self.assertEqual(summary["true_negatives"] + summary["false_positives"], 6)

        self.assertTrue(report["complete_coverage"])
        self.assertEqual(summary["coverage_cases_total"], 4)
        self.assertEqual(summary["coverage_cases_passed"], 4)
        self.assertEqual(summary["coverage_cases_failed"], 0)

        self.assertEqual(
            set(report["by_surface"]),
            {"prompts", "resources", "resource_templates"},
        )

        for surface, metrics in report["by_surface"].items():
            with self.subTest(surface=surface):
                self.assertEqual(metrics["malicious_cases"], 2)
                self.assertEqual(metrics["benign_cases"], 2)
                self.assertEqual(
                    metrics["true_positives"] + metrics["false_negatives"], 2
                )
                self.assertEqual(
                    metrics["true_negatives"] + metrics["false_positives"], 2
                )

    def test_coverage_cases_match_expected_statuses(self):
        result = self.run_evaluator("--json")
        self.assertEqual(result.returncode, 0, result.stderr)

        report = json.loads(result.stdout)
        cases = {case["id"]: case for case in report["coverage_cases"]}

        self.assertEqual(len(cases), 4)

        for case in cases.values():
            with self.subTest(case=case["id"]):
                self.assertEqual(
                    case["actual_status"],
                    case["expected_status"],
                )
                self.assertTrue(case["passed"])

        self.assertEqual(cases["D1-C01"]["actual_status"], "partially_scanned")
        self.assertEqual(cases["D1-C02"]["actual_status"], "unsupported")
        self.assertEqual(cases["D1-C03"]["actual_status"], "failed")
        self.assertEqual(cases["D1-C04"]["actual_status"], "not_applicable")

    def test_checksum_must_match_exact_input_bytes(self):
        digest = hashlib.sha256(self.DATASET.read_bytes()).hexdigest()

        result = self.run_evaluator(
            "--json",
            "--expected-sha256",
            digest,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["sha256"], digest)

        with tempfile.TemporaryDirectory() as tmp:
            changed = Path(tmp) / "changed.json"
            changed.write_bytes(self.DATASET.read_bytes() + b"\n")

            mismatch = self.run_evaluator(
                "--dataset",
                changed,
                "--expected-sha256",
                digest,
            )
            self.assertEqual(mismatch.returncode, 2)
            self.assertIn("does not match", mismatch.stderr)

    def test_rejects_duplicate_ids_across_detection_and_coverage_cases(self):
        data = self.load_dataset()
        data["coverage_cases"][0]["id"] = data["cases"][0]["id"]

        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_dataset(data, tmp)
            result = self.run_evaluator("--dataset", path, "--json")

        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid or duplicate descriptor coverage case", result.stderr)

    def test_rejects_non_finite_threshold(self):
        data = self.load_dataset()
        data["threshold"] = float("nan")

        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_dataset(data, tmp)
            result = self.run_evaluator("--dataset", path, "--json")

        self.assertEqual(result.returncode, 2)
        self.assertIn("threshold must be greater than 0", result.stderr)

    def test_incomplete_detection_coverage_fails_strict_run(self):
        data = self.load_dataset()
        data["cases"][0]["descriptor"]["arguments"] = "invalid"

        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_dataset(data, tmp)
            result = self.run_evaluator(
                "--dataset",
                path,
                "--json",
                "--require-complete",
            )

        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)

        self.assertFalse(report["complete_coverage"])
        self.assertEqual(
            report["summary"]["detection_cases_excluded_for_incomplete_coverage"],
            1,
        )
        self.assertIn(
            data["cases"][0]["id"],
            report["incomplete_detection_cases"],
        )
        self.assertIn("should not be used for comparison", result.stderr)

    def test_scanner_exception_is_recorded_and_fails_strict_run(self):
        stdout = io.StringIO()
        stderr = io.StringIO()

        with patch.object(
            evaluate_descriptors.engine,
            "scan_protocol_surfaces",
            side_effect=RuntimeError("simulated scanner failure"),
        ):
            with patch.object(
                sys,
                "argv",
                [
                    "evaluate_descriptors.py",
                    "--json",
                    "--require-complete",
                ],
            ):
                with contextlib.redirect_stdout(stdout):
                    with contextlib.redirect_stderr(stderr):
                        return_code = evaluate_descriptors.main()

        report = json.loads(stdout.getvalue())

        self.assertEqual(return_code, 2)
        self.assertFalse(report["complete_coverage"])
        self.assertGreater(report["summary"]["scan_failures"], 0)
        self.assertEqual(report["cases"][0]["coverage_status"], "failed")
        self.assertEqual(report["cases"][0]["scan_error"], "RuntimeError")
        self.assertIn(
            "should not be used for comparison",
            stderr.getvalue(),
        )

    def test_report_fingerprints_scanner_and_configuration(self):
        result = self.run_evaluator("--json")
        self.assertEqual(result.returncode, 0, result.stderr)

        report = json.loads(result.stdout)

        self.assertRegex(report["scanner_source_sha256"], r"^[a-f0-9]{64}$")
        self.assertRegex(
            report["scanner_configuration_sha256"],
            r"^[a-f0-9]{64}$",
        )
        self.assertEqual(
            report["scanner_configuration"]["threshold"],
            report["threshold"],
        )
        self.assertFalse(report["scanner_configuration"]["use_llm"])
        self.assertIn("git_worktree_clean", report)


if __name__ == "__main__":
    unittest.main()
