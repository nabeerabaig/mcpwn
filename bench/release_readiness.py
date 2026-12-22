#!/usr/bin/env python3
"""Reproduce offline release checks and save reviewable JSON reports."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HOLDOUTS = (
    ('tools', 'evaluate_holdout.py', 'holdout-v1.json',
     '41008bc3c8f5ea3862f2ec1feaddbc194d93f81634e640746667a9dfe0af3fb2',
     'reports/phase5/author-curated-baseline-v1.json'),
    ('descriptors', 'evaluate_descriptors.py', 'holdout-descriptors-v1.json',
     '88cd84ca38537ec9070b1de93cb52d6f8d916410fbc3737926f3d58ea668f3fb',
     'reports/phase6/author-curated-descriptor-baseline-v1.json'),
)


def outcome_map(report, field, columns):
    rows = report.get(field, [])
    result = {row['id']: tuple(row[key] for key in columns) for row in rows}
    if len(result) != len(rows):
        raise ValueError(f'duplicate {field} IDs')
    return result


def baseline_issues(current, historical, dataset, digest):
    issues = []
    # The original reports used CRLF checkouts. Accept only exact LF or CRLF
    # equivalence for historical provenance, not a reserialized JSON document.
    historical_crlf = hashlib.sha256(dataset.replace(b'\n', b'\r\n')).hexdigest()
    if historical['sha256'] not in (digest, historical_crlf):
        issues.append('historical dataset checksum is not explained by line endings')
    for key in ('threshold', 'summary', 'complete_coverage'):
        if current[key] != historical[key]:
            issues.append(f'{key} differs from the historical baseline')
    for field, columns in (
        ('cases', ('label', 'flagged', 'coverage_status')),
        ('coverage_cases', ('expected_status', 'actual_status', 'passed')),
    ):
        if outcome_map(current, field, columns) != outcome_map(historical, field, columns):
            issues.append(f'case-level outcomes differ for {field}')
    return issues


def run(output):
    output.mkdir(parents=True, exist_ok=False)
    checks = []

    def execute(name, args):
        try:
            result = subprocess.run([sys.executable, '-B', *args], cwd=ROOT,
                                    capture_output=True, encoding='utf-8', errors='replace',
                                    timeout=120, env={**os.environ, 'PYTHONUTF8': '1'})
        except subprocess.TimeoutExpired:
            checks.append({'name': name, 'passed': False, 'issues': ['timed out']})
            return None
        row = {'name': name, 'passed': result.returncode == 0, 'exit_code': result.returncode, 'issues': []}
        checks.append(row)
        (output / f'{name}.json').write_text(result.stdout, encoding='utf-8')
        if result.stderr:
            (output / f'{name}.stderr.txt').write_text(result.stderr, encoding='utf-8')
        return row

    execute('benign-suites', ['bench/evaluate_suites.py', '--json'])
    execute('detection-gate', ['bench/detection_gate.py', '--json'])
    execute('portfolio-audit', ['scanner/run.py', 'audit', 'bench/audit-manifest.json', '--format', 'json'])
    for name, script, fixture, digest, historical_path in HOLDOUTS:
        fixture_path = ROOT / 'bench' / fixture
        row = execute(name, [f'bench/{script}', '--dataset', str(fixture_path),
                             '--expected-sha256', digest, '--require-complete', '--json'])
        if row and row['passed']:
            try:
                current = json.loads((output / f'{name}.json').read_bytes())
                historical = json.loads((ROOT / historical_path).read_text(encoding='utf-8-sig'))
                row['issues'] = baseline_issues(current, historical, fixture_path.read_bytes(), digest)
            except (KeyError, ValueError, OSError, TypeError) as exc:
                row['issues'] = [f'baseline comparison failed: {exc}']
            row['passed'] = not row['issues']
    passed = all(row['passed'] for row in checks)
    (output / 'summary.json').write_text(json.dumps({'passed': passed, 'checks': checks}, indent=2) + '\n',
                                         encoding='utf-8')
    for row in checks:
        print(f"{'PASS' if row['passed'] else 'FAIL'} {row['name']}")
        for issue in row['issues']:
            print(f'  {issue}')
    return int(not passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True, help='new directory for check evidence')
    args = parser.parse_args()
    try:
        return run(args.output_dir)
    except OSError as exc:
        parser.exit(2, f'release readiness: {exc}\n')


if __name__ == '__main__':
    raise SystemExit(main())
