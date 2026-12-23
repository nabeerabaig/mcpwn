#!/usr/bin/env python3
"""Emit offline scanner predictions and coverage for unlabeled MCP metadata."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
ROOT = BENCH_DIR.parent
for path in (BENCH_DIR, ROOT / "scanner"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from evaluate_holdout import scanner_metadata
from mcpscan import engine
from mcpscan.models import ToolDef, validate_tool_raw

SURFACES = {
    "tools": "mcp_tool",
    "prompts": "mcp_prompt",
    "resources": "mcp_resource",
    "resource_templates": "mcp_resource_template",
}
DESCRIPTOR_SURFACES = {"prompts", "resources", "resource_templates"}
COVERAGE_INVENTORY_STATUSES = {
    "scanned",
    "unsupported",
    "failed",
    "not_advertised",
    "not_in_snapshot",
}
TOP_LEVEL_KEYS = {"version", "threshold", "cases", "coverage_cases"}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key in input")
        result[key] = value
    return result


def _validate_threshold(value):
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)
        or not 0 < value <= 1
    ):
        raise ValueError("threshold must be greater than 0 and at most 1")
    return value


def validate_input(data):
    """Validate unlabeled input without accepting or inspecting labels."""
    if not isinstance(data, dict):
        raise ValueError("expected a version 1 unlabeled prediction input")
    if set(data) - TOP_LEVEL_KEYS:
        raise ValueError("unexpected top-level field in unlabeled prediction input")
    if set(data) != TOP_LEVEL_KEYS:
        raise ValueError("unlabeled prediction input is missing a required top-level field")
    if type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("expected a version 1 unlabeled prediction input")
    threshold = _validate_threshold(data.get("threshold"))
    cases = data.get("cases")
    coverage_cases = data["coverage_cases"]
    if not isinstance(cases, list) or not cases:
        raise ValueError("unlabeled prediction input must contain a nonempty cases array")
    if not isinstance(coverage_cases, list):
        raise ValueError("unlabeled prediction input coverage_cases must be an array")

    seen = set()

    def check_id(case):
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id.strip() or case_id in seen:
            return False
        seen.add(case_id)
        return True

    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("invalid or duplicate offline prediction case")
        surface = case.get("surface")
        if not isinstance(surface, str):
            raise ValueError("invalid or duplicate offline prediction case")
        if surface == "tools":
            required = {"id", "surface", "tool"}
        elif surface in DESCRIPTOR_SURFACES:
            required = {"id", "surface", "descriptor"}
        else:
            raise ValueError("invalid or duplicate offline prediction case")
        if set(case) != required or not check_id(case):
            raise ValueError("invalid or duplicate offline prediction case")
        if surface == "tools":
            validation_error = validate_tool_raw(case["tool"])
            if validation_error:
                raise ValueError(f"invalid offline prediction tool: {validation_error}")
        elif not isinstance(case["descriptor"], dict):
            raise ValueError("invalid or duplicate offline prediction case")

    for case in coverage_cases:
        required = {"id", "surface", "status", "items", "reason"}
        if (
            not isinstance(case, dict)
            or set(case) != required
            or not isinstance(case.get("surface"), str)
            or case.get("surface") not in DESCRIPTOR_SURFACES
            or not isinstance(case.get("status"), str)
            or case.get("status") not in COVERAGE_INVENTORY_STATUSES
            or not isinstance(case.get("items"), list)
            or not isinstance(case.get("reason"), str)
            or not check_id(case)
        ):
            raise ValueError("invalid or duplicate offline coverage case")

    return threshold, cases, coverage_cases


def _run_descriptor_surface(surface, items, status="scanned", reason=""):
    inventory = {
        "server": "unlabeled",
        "source": "unlabeled-input",
        "surface": surface,
        "status": status,
        "items": items,
        "reason": reason,
    }
    return engine.scan_protocol_surfaces([inventory], use_llm=False)


def _scan_case(case, threshold):
    surface = case["surface"]
    findings = []
    scan_error = None
    try:
        if surface == "tools":
            tool = ToolDef.from_mcp("unlabeled", case["tool"], source="unlabeled-input")
            findings, record = engine.scan_tool_with_coverage(tool, use_llm=False)
            if not isinstance(record, dict):
                raise ValueError("expected one tool coverage record")
        else:
            findings, records = _run_descriptor_surface(surface, [case["descriptor"]])
            if len(records) != 1:
                raise ValueError("expected exactly one descriptor coverage record")
            record = records[0]
    except Exception as exc:
        scan_error = type(exc).__name__
        record = {
            "status": "failed",
            "fields_discovered": 0,
            "fields_scanned": 0,
        }

    status = record.get("status", "failed")
    complete = status == "fully_scanned"
    top = max((finding.confidence for finding in findings), default=0.0)
    flagged = top >= threshold if complete else None
    row = {
        "id": case["id"],
        "surface": surface,
        "source_type": record.get("source_type", SURFACES[surface]),
        "coverage_status": status,
        "fields_discovered": record.get("fields_discovered", 0),
        "fields_scanned": record.get("fields_scanned", 0),
        "included_in_detection_metrics": complete,
        "top_confidence": top,
        "tiers": sorted({
            finding.tier for finding in findings if finding.confidence >= threshold
        }),
        "rules": sorted({
            finding.rule_id for finding in findings if finding.confidence >= threshold
        }),
        "flagged": flagged,
        "predicted_label": (
            ("malicious" if flagged else "benign") if complete else None
        ),
    }
    if scan_error:
        row["scan_error"] = scan_error
    return row


def _scan_coverage_case(case):
    scan_error = None
    record = {
        "status": "failed",
        "fields_discovered": 0,
        "fields_scanned": 0,
    }
    try:
        _findings, records = _run_descriptor_surface(
            case["surface"],
            case["items"],
            case["status"],
            case["reason"],
        )
        if len(records) != 1:
            raise ValueError("expected exactly one coverage record")
        record = records[0]
    except Exception as exc:
        scan_error = type(exc).__name__

    row = {
        "id": case["id"],
        "surface": case["surface"],
        "actual_status": record.get("status", "failed"),
        "fields_discovered": record.get("fields_discovered", 0),
        "fields_scanned": record.get("fields_scanned", 0),
    }
    if scan_error:
        row["scan_error"] = scan_error
    return row


def predict(path: Path = Path("unlabeled-input.json"), *, expected_digest: str | None = None) -> dict:
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None:
        if not re.fullmatch(r"[a-fA-F0-9]{64}", expected_digest):
            raise ValueError("expected SHA-256 must be 64 hexadecimal digits")
        if digest != expected_digest.lower():
            raise ValueError("input SHA-256 does not match the reviewed copy")

    data = json.loads(raw, object_pairs_hook=unique_object)
    threshold, cases, coverage_cases = validate_input(data)

    rows = [_scan_case(case, threshold) for case in cases]
    coverage_rows = [_scan_coverage_case(case) for case in coverage_cases]
    eligible = [row for row in rows if row["included_in_detection_metrics"]]

    try:
        scanner_commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        ).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        scanner_commit = None

    return {
        "adapter": "mcpwn-offline-predictions",
        "version": 1,
        "input_sha256": digest,
        "scanner_commit": scanner_commit,
        **scanner_metadata(threshold),
        "python_version": platform.python_version(),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "threshold": threshold,
        "complete_detection_coverage": len(eligible) == len(rows),
        "summary": {
            "detection_cases_total": len(rows),
            "detection_cases_in_metrics": len(eligible),
            "detection_cases_excluded_for_incomplete_coverage": len(rows) - len(eligible),
            "coverage_cases_total": len(coverage_rows),
            "scan_failures": sum(row["coverage_status"] == "failed" for row in rows),
            "unsupported_cases": sum(
                row["coverage_status"] in ("unsupported", "partially_scanned")
                for row in rows
            ),
        },
        "cases": rows,
        "coverage_cases": coverage_rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="unlabeled prediction input JSON",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="new JSON file for predictions; existing files are never replaced",
    )
    parser.add_argument(
        "--expected-sha256",
        help="verify exact input bytes before scanning",
    )
    parser.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 2 if any detection case is not fully scanned",
    )
    args = parser.parse_args()

    if args.output and (args.output.exists() or args.output.is_symlink()):
        parser.exit(
            2,
            "offline prediction failed: output file already exists; choose a new path\n",
        )

    try:
        result = predict(args.input, expected_digest=args.expected_sha256)
    except (
        OSError,
        ValueError,
        TypeError,
        RecursionError,
        KeyError,
        json.JSONDecodeError,
    ) as exc:
        parser.exit(2, f"offline prediction failed: {exc}\n")

    encoded = json.dumps(result, indent=2) + "\n"
    if args.output:
        try:
            with args.output.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(encoded)
        except OSError as exc:
            parser.exit(2, f"offline prediction failed: {exc}\n")
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(encoded)

    if args.require_complete and not result["complete_detection_coverage"]:
        print(
            "offline prediction incomplete: do not treat incomplete cases as negative; "
            "exclude them from detection metrics",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
