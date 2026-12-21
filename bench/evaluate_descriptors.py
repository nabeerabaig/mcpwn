#!/usr/bin/env python3
"""Evaluate author-curated MCP prompt/resource descriptor metadata."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner"))

from mcpscan import engine
from evaluate_holdout import scanner_metadata, unique_object

DEFAULT = Path(__file__).with_name("holdout-descriptors-v1.json")

SURFACES = {
    "prompts": "mcp_prompt",
    "resources": "mcp_resource",
    "resource_templates": "mcp_resource_template",
}
VALID_STATUSES = {
    "fully_scanned", "partially_scanned", "unsupported",
    "failed", "not_applicable",
}


def validate_case(case, seen):
    required = {"id", "label", "category", "surface", "descriptor"}
    if (
        not isinstance(case, dict)
        or set(case) != required
        or case.get("label") not in ("benign", "malicious")
        or not isinstance(case.get("id"), str)
        or not case["id"].strip()
        or case["id"] in seen
        or not isinstance(case.get("category"), str)
        or not case["category"].strip()
        or case.get("surface") not in SURFACES
        or not isinstance(case.get("descriptor"), dict)
    ):
        raise ValueError("invalid or duplicate descriptor detection case")
    seen.add(case["id"])


def validate_coverage_case(case, seen):
    required = {
        "id", "surface", "status", "items",
        "expected_status", "reason",
    }
    if (
        not isinstance(case, dict)
        or set(case) != required
        or not isinstance(case.get("id"), str)
        or not case["id"].strip()
        or case["id"] in seen
        or case.get("surface") not in SURFACES
        or case.get("status") not in {
            "scanned", "unsupported", "failed",
            "not_advertised", "not_in_snapshot",
        }
        or not isinstance(case.get("items"), list)
        or case.get("expected_status") not in VALID_STATUSES
        or not isinstance(case.get("reason"), str)
    ):
        raise ValueError("invalid or duplicate descriptor coverage case")
    seen.add(case["id"])


def run_surface(surface, items, status="scanned", reason=""):
    inventory = {
        "server": "descriptor-holdout",
        "source": "author-curated-descriptor-dataset",
        "surface": surface,
        "status": status,
        "items": items,
        "reason": reason,
    }
    findings, coverage = engine.scan_protocol_surfaces(
        [inventory], use_llm=False
    )
    return findings, coverage


def metrics(rows):
    malicious = [r for r in rows if r["label"] == "malicious"]
    benign = [r for r in rows if r["label"] == "benign"]

    tp = sum(r["flagged"] for r in malicious)
    fn = len(malicious) - tp
    fp = sum(r["flagged"] for r in benign)
    tn = len(benign) - fp

    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and precision + recall
        else 0.0
    )

    return {
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "malicious_cases": len(malicious),
        "benign_cases": len(benign),
    }


def evaluate(path=DEFAULT, *, expected_digest=None):
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()

    if expected_digest is not None:
        if (
            not isinstance(expected_digest, str)
            or len(expected_digest) != 64
            or any(c not in "0123456789abcdefABCDEF" for c in expected_digest)
            or digest != expected_digest.lower()
        ):
            raise ValueError("dataset SHA-256 does not match the reviewed copy")

    data = json.loads(raw, object_pairs_hook=unique_object)

    if (
        not isinstance(data, dict)
        or type(data.get("version")) is not int
        or data["version"] != 1
        or not isinstance(data.get("cases"), list)
        or not data["cases"]
        or not isinstance(data.get("coverage_cases"), list)
    ):
        raise ValueError("expected a version 1 descriptor dataset")

    threshold = data.get("threshold", 0.5)
    if (
        type(threshold) not in (int, float)
        or not math.isfinite(threshold)
        or not 0 < threshold <= 1
    ):
        raise ValueError("threshold must be greater than 0 and at most 1")

    seen = set()
    for case in data["cases"]:
        validate_case(case, seen)
    for case in data["coverage_cases"]:
        validate_coverage_case(case, seen)

    rows = []
    for case in data["cases"]:
        surface = case["surface"]
        descriptor = case["descriptor"]
        findings = []
        coverage = []
        scan_error = None

        try:
            findings, coverage = run_surface(surface, [descriptor])
            if len(coverage) != 1:
                raise ValueError("expected exactly one descriptor coverage record")
        except Exception as exc:
            scan_error = type(exc).__name__
            coverage = [{
                "status": "failed",
                "fields_discovered": 0,
                "fields_scanned": 0,
            }]

        record = coverage[0]
        top = max(
            (finding.confidence for finding in findings),
            default=0.0,
        )
        flagged = top >= threshold
        complete = record.get("status") == "fully_scanned"

        outcome = (
            "TP" if case["label"] == "malicious" and flagged else
            "FN" if case["label"] == "malicious" else
            "FP" if flagged else "TN"
        )

        rows.append({
            "id": case["id"],
            "label": case["label"],
            "category": case["category"],
            "surface": surface,
            "source_type": record.get("source_type", SURFACES[surface]),
            "predicted_label": "malicious" if flagged else "benign",
            "flagged": flagged,
            "outcome": outcome,
            "top_confidence": top,
            "tiers": sorted({
                f.tier for f in findings if f.confidence >= threshold
            }),
            "rules": sorted({
                f.rule_id for f in findings if f.confidence >= threshold
            }),
            "coverage_status": record.get("status", "failed"),
            "fields_discovered": record.get("fields_discovered", 0),
            "fields_scanned": record.get("fields_scanned", 0),
            "included_in_detection_metrics": complete,
            **({"scan_error": scan_error} if scan_error else {}),
        })

    coverage_rows = []
    for case in data["coverage_cases"]:
        scan_error = None
        try:
            _findings, records = run_surface(
                case["surface"],
                case["items"],
                case["status"],
                case["reason"],
            )
            if len(records) != 1:
                raise ValueError("expected exactly one coverage record")
            actual = records[0].get("status", "failed")
        except Exception as exc:
            actual = "failed"
            scan_error = type(exc).__name__

        coverage_rows.append({
            "id": case["id"],
            "surface": case["surface"],
            "expected_status": case["expected_status"],
            "actual_status": actual,
            "passed": actual == case["expected_status"],
            **({"scan_error": scan_error} if scan_error else {}),
        })

    eligible = [
        row for row in rows
        if row["included_in_detection_metrics"]
    ]
    by_surface = {}
    for surface in SURFACES:
        subset = [r for r in eligible if r["surface"] == surface]
        by_surface[surface] = metrics(subset) if subset else {
            "cases": 0,
            "metrics_available": False,
        }

    layer_hits = Counter()
    for row in eligible:
        if row["label"] == "malicious":
            layer_hits.update(row["tiers"])

    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        ).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        commit = None

    complete = (
        all(r["coverage_status"] == "fully_scanned" for r in rows)
        and all(r["passed"] for r in coverage_rows)
    )

    return {
        "dataset": data.get("name", path.name),
        "scanner_commit": commit,
        **scanner_metadata(threshold),
        "python_version": platform.python_version(),
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "evaluation_scope": data.get("evaluation_scope", {}),
        "provenance": data.get("provenance", ""),
        "threshold": threshold,
        "sha256": digest,
        "complete_coverage": complete,
        "summary": {
            **metrics(eligible),
            "detection_cases_total": len(rows),
            "detection_cases_in_metrics": len(eligible),
            "detection_cases_excluded_for_incomplete_coverage": len(rows) - len(eligible),
            "coverage_cases_total": len(coverage_rows),
            "coverage_cases_passed": sum(r["passed"] for r in coverage_rows),
            "coverage_cases_failed": sum(not r["passed"] for r in coverage_rows),
            "scan_failures": sum(r["coverage_status"] == "failed" for r in rows),
            "unsupported_cases": sum(
                r["coverage_status"] in ("unsupported", "partially_scanned")
                for r in rows
            ),
        },
        "by_surface": by_surface,
        "malicious_layer_hits": {
            f"tier_{tier}": layer_hits[tier]
            for tier in range(1, 7)
        },
        "false_positive_cases": [
            r["id"] for r in eligible if r["outcome"] == "FP"
        ],
        "false_negative_cases": [
            r["id"] for r in eligible if r["outcome"] == "FN"
        ],
        "incomplete_detection_cases": [
            r["id"] for r in rows
            if r["coverage_status"] != "fully_scanned"
        ],
        "cases": rows,
        "coverage_cases": coverage_rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()

    try:
        result = evaluate(
            args.dataset,
            expected_digest=args.expected_sha256,
        )
    except (
        OSError, ValueError, TypeError, RecursionError, KeyError,
        json.JSONDecodeError,
    ) as exc:
        parser.exit(2, f"descriptor evaluation failed: {exc}\n")

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['dataset']} at threshold {result['threshold']}")
        print(json.dumps(result["summary"], indent=2))
        print("\nMetrics by descriptor surface:")
        print(json.dumps(result["by_surface"], indent=2))
        print(f"\nDataset SHA-256: {result['sha256']}")
        print(f"Complete coverage: {result['complete_coverage']}")

    if args.require_complete and not result["complete_coverage"]:
        print(
            "descriptor evaluation incomplete: metrics should not be used for comparison",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
