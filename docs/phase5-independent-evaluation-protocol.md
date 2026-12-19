# Phase 5: Independent Evaluation Protocol

## 1. Purpose

This protocol defines how MCPwn will undergo an independent evaluation of its
security detection capabilities.

The objective is to obtain an evaluation that is reproducible, transparently
documented, and not influenced by detector development or tuning.

The existing `bench/holdout-v1.json` is an author-curated baseline. It must not
be described as an independently sourced dataset or independent validation.

## 2. Evaluation independence

The independent evaluation must be coordinated by a reviewer who did not
develop, configure, or tune the scanner being evaluated.

The reviewer must:

- Disclose any professional, financial, personal, or project relationship
  that could create a conflict of interest.
- Select or source the evaluation cases independently.
- Define inclusion, exclusion, and labelling criteria before evaluation.
- Keep unreleased evaluation cases confidential until the scanner and
  evaluation configuration have been frozen.
- Record who created, reviewed, labelled, and executed the evaluation.

A reviewer with a relevant conflict must disclose it. The report must explain
how the conflict was handled.

The scanner author must not choose cases based on expected scanner performance
or change detection rules after learning the hidden cases.

If the scanner author gains access to the hidden dataset before the evaluation
is complete, the dataset must no longer be described as an independent holdout.

## 3. Dataset sourcing and construction

The independent reviewer is responsible for selecting and documenting a
new dataset.

The dataset should contain both malicious and benign MCP tool metadata and
should cover a justified range of relevant categories and source types.

The reviewer must document:

- Dataset name and version.
- Original sources or synthetic-data methodology.
- Inclusion and exclusion criteria.
- Label definitions and labelling procedure.
- Category and source-type distribution.
- Any duplicate or near-duplicate cases.
- Known limitations and possible sampling bias.
- Any licensing, privacy, or redistribution restrictions.

Do not include real credentials, secrets, private configuration files, or
unauthorized operational material.

Synthetic cases may be included, but their synthetic origin must be disclosed.
They must not be presented as real-world observations.

Ambiguous cases must be documented and adjudicated by the reviewer or an
additional qualified reviewer. Unresolved cases must be excluded from the
primary accuracy calculation and reported separately.

The reviewer must justify the dataset size and composition. No arbitrary
sample count should be treated as proof of statistical representativeness.

## 4. Labelling procedure

The reviewer must establish the labelling criteria before inspecting scanner
predictions.

Each included case must have:

- A unique case identifier.
- A ground-truth label.
- A category.
- A source type.
- The MCP tool metadata required by the evaluator.

The accepted labels are `malicious` and `benign`.

Where possible, labels should be independently reviewed by a second person.
Disagreements must be recorded and resolved before the dataset is frozen.

Scanner output must not be used to determine ground-truth labels.

## 5. Scanner and evaluation freeze

Before the hidden evaluation dataset is provided to the scanner author, the
reviewer must record and freeze:

- Scanner Git commit.
- Git branch and working-tree status.
- Scanner source revision.
- Detection configuration and threshold.
- Python version.
- Dependency versions or lockfile.
- Evaluation script revision.
- Dataset schema and labelling criteria.

The scanner must not be modified after the freeze and before the evaluation.

The existing evaluator fingerprints selected scanner source files. This is
useful provenance evidence, but it is not a complete fingerprint of every
possible dependency or execution environment. The full Git commit and relevant
environment information must therefore also be recorded.

Record the installed Python dependencies using `py -3 -m pip freeze`, or
preserve the project's dependency lockfile where available. Record the
dependency inventory or lockfile alongside the evaluation report. If the
environment cannot be reproduced exactly, disclose that limitation.

Any scanner, configuration, dependency, or evaluation-rule change after the
freeze invalidates the original frozen evaluation. A changed revision requires
a new evaluation record and, where the hidden dataset has been exposed, a new
independent dataset.

## 6. Dataset integrity

The reviewer must freeze the dataset as a versioned JSON file.

The reviewer must calculate its SHA-256 digest and communicate the expected
digest through a separate trusted channel.

The dataset must contain both labels and satisfy the evaluator's schema.

The reviewer must preserve the exact evaluated bytes. Reformatting, editing,
or reserializing the file after calculating its digest changes the file
identity and requires a new digest.

The dataset may remain private where licensing, privacy, or evaluation
integrity requires it. The report can record its name, digest, size, and
provenance without publishing its contents.

## 7. Evaluation execution

The reviewer must run the evaluation against the frozen scanner revision,
the exact frozen dataset, and the expected SHA-256 digest.

Example:

```powershell
py -3 bench/evaluate_holdout.py --dataset review-set.json --expected-sha256 REVIEWED_SHA256 --require-complete --json
```

Replace `REVIEWED_SHA256` with the actual 64-character digest supplied by
the reviewer.

The evaluation must use the same threshold and configuration that were
registered before the hidden dataset was evaluated.

The current evaluator reads its threshold from the dataset. The reviewer
must therefore verify that the dataset's threshold field matches the
pre-registered threshold before freezing the dataset. Record this value in
the evaluation plan. Do not change it after inspecting scanner predictions.

The reviewer must retain the complete machine-readable output and record
the command, execution environment, date, and exit code.

A checksum mismatch or incomplete scan invalidates the primary accuracy
comparison. Diagnostic output may be retained, but incomplete metrics must
not be presented as a successful evaluation.

## 8. Required metrics

The report must include:

- Total dataset size.
- Malicious and benign case counts.
- True positives (TP).
- False positives (FP).
- True negatives (TN).
- False negatives (FN).
- Precision.
- Recall.
- F1 score.
- Scan failures.
- Unsupported cases.
- Coverage status.
- Results by category and source type, where available.

Metrics must be interpreted in the context of dataset size and composition.

A small or biased dataset cannot establish general real-world detection
performance. The report must disclose this limitation.

Complete scan coverage does not mean that detections are accurate.

## 9. Evaluation integrity acceptance criteria

An evaluation may be described as independently conducted only when:

1. Reviewer independence and conflicts are documented.
2. Dataset sourcing and labelling procedures are documented.
3. The scanner and evaluation configuration were frozen before exposure
   to the hidden cases.
4. The dataset contains both labels and passes schema validation.
5. The expected dataset SHA-256 matches the exact evaluated bytes.
6. The evaluation completes without scan failures or unsupported cases
   that invalidate the primary comparison.
7. The full report and execution provenance are retained.
8. The scope and limitations are disclosed.

These criteria establish evaluation integrity. They do not establish that
MCPwn meets a particular detection-performance target.

Any performance threshold, if required, must be specified before evaluation.
It must not be selected retrospectively to make the results appear successful.

## 10. Evaluation scope

The current holdout evaluator covers MCP tool metadata scanning:

- Tool names.
- Tool descriptions.
- Input schemas.

It does not evaluate:

- Agent instruction-file scanning.
- Runtime model behaviour.
- End-to-end agent execution.
- Every possible MCP implementation or deployment environment.

The final report must not generalize results beyond the tested scope.

## 11. Required final report

The final report must contain:

1. Evaluation title and version.
2. Reviewer identity or an appropriate confidential reviewer identifier.
3. Independence and conflict-of-interest disclosure.
4. Dataset provenance and labelling methodology.
5. Dataset name, version, case count, and SHA-256.
6. Scanner commit and working-tree status.
7. Python and dependency versions.
8. Evaluation script revision and configuration.
9. Execution date, command, and exit code.
10. Confusion matrix and required performance metrics.
11. Coverage, failures, and unsupported-case information.
12. Category and source-type results where available.
13. Deviations from this protocol.
14. Limitations, interpretation, and conclusion.

The complete machine-readable evaluator output must be retained alongside
the human-readable report, subject to applicable privacy and licensing
restrictions.

## 12. Reporting and claims

Use precise language when describing results.

Before an independent review has occurred, describe the existing V1 results
as an author-curated baseline only.

After a valid independent review, describe what was evaluated, who conducted
it, and the exact scope of the findings.

Do not claim certification, universal security, production readiness, or
real-world effectiveness solely from a successful benchmark execution.

If the dataset becomes known to detector authors or is used for tuning,
retire it as an independent holdout. Any subsequent independent evaluation
must use a fresh, separately controlled dataset.

## 13. Relationship to existing documentation

This document extends `docs/holdout-review-protocol.md`.

The existing document describes the operational use of the holdout evaluator.
This Phase 5 protocol defines the independence, freeze, provenance, labelling,
and reporting requirements for a credible external evaluation.

The author-curated V1 dataset remains a historical baseline and must not be
relabelled as independent.
