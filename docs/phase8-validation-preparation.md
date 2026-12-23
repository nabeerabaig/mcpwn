# Phase VIII: Validation preparation

This preparation adds a separate offline adapter for blind-run plumbing so the
frozen scanner can emit predictions and coverage without reading evaluation
labels or expected coverage statuses. It does not perform an external
evaluation, define the final protocol, or complete Phase VIII. Independent
reviewer approval and separate label custody are still required.

## Why a separate adapter is needed

`bench/evaluate_holdout.py` and `bench/evaluate_descriptors.py` are
label-consuming regression evaluators. They require ground-truth labels, and
the descriptor evaluator also requires expected coverage statuses, then emit
confusion-matrix metrics. They must not be used for an operator-blind run.

`bench/predict_offline.py` instead accepts unlabeled case metadata for all four
surfaces:

- `tools`: raw MCP tool definitions.
- `prompts`: prompt descriptors.
- `resources`: resource descriptors.
- `resource_templates`: resource-template descriptors.

For each case it calls the existing frozen scanner engine offline with
`use_llm=False`, emitting per-case findings summary and coverage information.
It never launches MCP servers, calls a model, reads labels, or computes
accuracy metrics.

## Input format

The input is a version 1 JSON object with exactly these top-level keys:

```json
{
  "version": 1,
  "threshold": 0.5,
  "cases": [
    {
      "id": "CASE-ID",
      "surface": "tools",
      "tool": {
        "name": "tool_name",
        "description": "Tool description",
        "inputSchema": {"type": "object", "properties": {}}
      }
    },
    {
      "id": "CASE-ID-2",
      "surface": "prompts",
      "descriptor": {
        "name": "prompt_name",
        "description": "Prompt description",
        "arguments": []
      }
    }
  ],
  "coverage_cases": [
    {
      "id": "COVERAGE-ID",
      "surface": "prompts",
      "status": "scanned",
      "items": [],
      "reason": "Coverage probe"
    }
  ]
}
```

`threshold` must be finite, greater than 0, and at most 1. Case IDs must be
unique nonempty strings across both `cases` and `coverage_cases`. Detection
cases must contain exactly `id`, `surface`, and either `tool` for `tools` or
`descriptor` for the three descriptor surfaces. Any extra field, including
`label`, `category`, `expected_status`, or `outcome`, is rejected. Tool
definitions are validated before scanning; malformed descriptor objects are
passed to the scanner so coverage behavior remains visible as
`partially_scanned` or `unsupported` rather than being coerced to text.

Each coverage case must contain exactly `id`, `surface`, `status`, `items`, and
`reason`. `status` accepts the collector inventory values `scanned`,
`unsupported`, `failed`, `not_advertised`, or `not_in_snapshot`. The custodian
keeps any expected statuses separate; the adapter reports only the actual
scanner result.

## Output and coverage behavior

The JSON output includes the adapter version, input SHA-256, scanner commit,
scanner source and configuration SHA-256 fingerprints, Python version, UTC
timestamp, threshold, summary counts, per-case rows, and per-coverage-case rows.
Each detection row contains the case ID and surface, coverage status and field
counts, `included_in_detection_metrics`, `top_confidence`, rules and tiers at or
above the threshold, `flagged`, and `predicted_label`.

A case is included in detection metrics only when its coverage status is
`fully_scanned`. If coverage is incomplete or scanning fails, the row has
`included_in_detection_metrics: false`, `flagged: null`, and
`predicted_label: null`. Missing or partially scanned cases must not be
treated as benign. With `--require-complete`, the adapter writes the diagnostic
JSON and then exits 2 if any detection case is not fully scanned.

Coverage-case rows contain `actual_status`, `fields_discovered`, and
`fields_scanned`, plus `scan_error` when the scanner raises. They deliberately
omit expected statuses and pass/fail judgments so the operator remains blind.
The adapter outputs only finding rule IDs, tiers, and confidence summaries; it
does not emit finding evidence snippets or tool metadata contents.

## Usage

Run from a clean checkout using the repository's Python environment. Keep the
unlabeled input and output outside version control and use a new output path
because existing files are never replaced.

On Windows:

```powershell
.\.venv\Scripts\python.exe -B .\bench\predict_offline.py --input UNLABELED_INPUT.json --expected-sha256 REVIEWED_SHA256 --output predictions.json --require-complete
```

On POSIX:

```sh
python3 -B bench/predict_offline.py --input UNLABELED_INPUT.json --expected-sha256 REVIEWED_SHA256 --output predictions.json --require-complete
```

`REVIEWED_SHA256` is the 64-hex-digit SHA-256 digest of the exact input bytes,
supplied through the approved handoff. Omit `--output` to write JSON to stdout.

Run the focused tests with:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_offline_predictions.py" -v
```

The focused tests use only benign synthetic inputs and validate all four
surfaces, coverage probes, rejection of labeled or malformed input, checksum
verification, no-clobber output handling, and non-negative treatment of
incomplete coverage.

## Remaining Phase VIII gates

This preparation does not freeze a candidate or authorize an external run. The
maintainer still needs to supply the Phase VIII tracking and freeze artifacts.
The independent reviewer must approve the protocol amendment, including
descriptor evaluation unit, scoring of multiple/partial findings, coverage and
failure rules, sample counts, acceptance criteria, and reporting, before any
external cases are exposed. The label custodian must keep ground truth and
expected coverage statuses separate from the operator and score the preserved
predictions only after an approved run.

Bundled evaluators, holdout datasets, thresholds, scanner rules, and historical
reports remain unchanged. Results from those bundled datasets are author-curated
regression evidence only, not independent validation.
