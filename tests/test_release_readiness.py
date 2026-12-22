import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
from release_readiness import baseline_issues, HOLDOUTS


class ReleaseReadinessTests(unittest.TestCase):
    def test_equal_totals_cannot_hide_changed_case_outcomes(self):
        _, _, fixture, digest, historical = HOLDOUTS[0]
        baseline = json.loads((ROOT / historical).read_text(encoding='utf-8-sig'))
        current = json.loads(json.dumps(baseline))
        flagged = next(row for row in current['cases'] if row['label'] == 'malicious' and row['flagged'])
        missed = next(row for row in current['cases'] if row['label'] == 'malicious' and not row['flagged'])
        flagged['flagged'], missed['flagged'] = False, True
        issues = baseline_issues(current, baseline, (ROOT / 'bench' / fixture).read_bytes(), digest)
        self.assertEqual(issues, ['case-level outcomes differ for cases'])

    def test_cli_creates_evidence_without_overwriting_it(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / 'evidence'
            command = [sys.executable, '-B', str(ROOT / 'bench/release_readiness.py'), '--output-dir', str(output)]
            first = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            summary = (output / 'summary.json').read_bytes()
            self.assertEqual(len(json.loads(summary)['checks']), 5)
            second = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertEqual(second.returncode, 2)
            self.assertEqual((output / 'summary.json').read_bytes(), summary)
