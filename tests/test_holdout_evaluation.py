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

import evaluate_holdout


class HoldoutEvaluationTests(unittest.TestCase):
    def test_frozen_holdout_is_separate_and_reports_metrics(self):
        result = subprocess.run([sys.executable, str(ROOT / "bench/evaluate_holdout.py"), "--json"],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(len(report["cases"]), 12)
        self.assertEqual(report["summary"]["malicious_cases"], 6)
        self.assertEqual(report["summary"]["benign_cases"], 6)
        self.assertEqual(report["summary"]["true_positives"] + report["summary"]["false_negatives"], 6)
        self.assertEqual(report["summary"]["true_negatives"] + report["summary"]["false_positives"], 6)
        self.assertIn("not used to tune", report["provenance"].lower())
        self.assertIn("independently sourced", report["provenance"].lower())
        self.assertIn("by_source_type", report)
        self.assertIn("malicious_layer_hits", report)

    def run_holdout(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "bench/evaluate_holdout.py"), *map(str, args)],
                              capture_output=True, text=True, timeout=30)

    def test_checksum_must_match_exact_input_bytes(self):
        bundled = ROOT / 'bench/holdout-v1.json'
        digest = hashlib.sha256(bundled.read_bytes()).hexdigest()
        result = self.run_holdout('--expected-sha256', digest, '--json', '--require-complete')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['sha256'], digest)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'changed.json'
            path.write_bytes(bundled.read_bytes() + b'\n')
            mismatch = self.run_holdout('--dataset', path, '--expected-sha256', digest)
            self.assertEqual(mismatch.returncode, 2)
            self.assertIn('does not match', mismatch.stderr)

    def test_incomplete_coverage_preserves_report_but_fails_strict_run(self):
        data = json.loads((ROOT / 'bench/holdout-v1.json').read_bytes())
        data['cases'][0]['tool']['inputSchema'] = {'default': 'x' * 1_000_001}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'incomplete.json'
            path.write_text(json.dumps(data), encoding='utf-8')
            result = self.run_holdout('--dataset', path, '--json', '--require-complete')
            self.assertEqual(result.returncode, 2)
            self.assertFalse(json.loads(result.stdout)['complete_coverage'])
            self.assertIn('should not be used for comparison', result.stderr)


    def test_report_fingerprints_scanner_and_configuration(self):
        result = self.run_holdout('--json')
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertRegex(report['scanner_source_sha256'], r'^[a-f0-9]{64}$')
        self.assertRegex(report['scanner_configuration_sha256'], r'^[a-f0-9]{64}$')
        self.assertEqual(report['scanner_configuration']['threshold'], report['threshold'])
        self.assertFalse(report['scanner_configuration']['use_llm'])
        self.assertIn('scanner/mcpscan/tier3.py', report['scanner_configuration']['scanner_source_files'])
        self.assertIn('git_worktree_clean', report)

    def test_rejects_blank_case_metadata(self):
        original = json.loads((ROOT / 'bench/holdout-v1.json').read_text(encoding='utf-8'))
        for field, value in (('category', ''), ('source_type', '   '), ('id', '   ')):
            with self.subTest(field=field):
                data = json.loads(json.dumps(original))
                data['cases'][0][field] = value
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / 'invalid.json'
                    path.write_text(json.dumps(data), encoding='utf-8')
                    result = self.run_holdout('--dataset', path, '--json')
                    self.assertEqual(result.returncode, 2)
                    self.assertIn('invalid or duplicate holdout case', result.stderr)

    def test_rejects_non_finite_threshold(self):
        data = json.loads((ROOT / 'bench/holdout-v1.json').read_bytes())
        data['threshold'] = float('nan')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'invalid-threshold.json'
            path.write_text(json.dumps(data), encoding='utf-8')
            result = self.run_holdout('--dataset', path, '--json')
            self.assertEqual(result.returncode, 2)
            self.assertIn('threshold must be greater than 0', result.stderr)


    def test_scanner_exception_is_recorded_and_fails_strict_run(self):
        stdout = io.StringIO()
        stderr = io.StringIO()

        with patch.object(
            evaluate_holdout.engine,
            "scan_tool_with_coverage",
            side_effect=RuntimeError("simulated scanner failure"),
        ):
            with patch.object(
                sys,
                "argv",
                ["evaluate_holdout.py", "--json", "--require-complete"],
            ):
                with contextlib.redirect_stdout(stdout):
                    with contextlib.redirect_stderr(stderr):
                        return_code = evaluate_holdout.main()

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


if __name__ == "__main__":
    unittest.main()
