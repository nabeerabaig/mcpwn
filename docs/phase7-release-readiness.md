# Phase VII: Release readiness

Run from a clean checkout. Use a new evidence directory for each run.

```sh
python -m pip install PyYAML
python -B -m unittest discover -s tests
python -B bench/release_readiness.py --output-dir release-evidence
```

The release script runs the benign suites, case-level detection regression gate, offline portfolio audit, and both strict holdout evaluators. It never launches MCP servers or calls a model. It writes individual reports, diagnostics if present, and `summary.json`; exit 0 means checks passed, 1 means a check failed, and 2 means output setup failed. The output directory must not exist so a previous run is not overwritten. Evidence may contain case IDs or scanner metadata; review before sharing privately supplied inputs or reports.

Both holdouts are pinned to the exact LF bytes in Git. The Phase V and VI historical reports retain their original CRLF digests. The runner verifies that CRLF conversion fully explains the historical hash difference and checks current metrics and case-level outcomes against those reports. Equal totals do not hide changed individual outcomes. An intentional baseline change requires explicit review; do not edit historical records to make a gate pass.

## Release checklist

- Verify the pull request changes only intended files and has no unresolved critical issues. Include the exact tested commit, local test results, known misses, and the CI evidence links in its description.
- Wait for the existing unit-test jobs and the **Release readiness** checks to pass on Linux and Windows. Check both evidence summaries. The release workflow runs offline checks; the existing workflows run the full suite.
- Merge only the reviewed revision. Verify the new `main` commit and check its CI results before tagging or distributing anything.
- If a regression appears after merge, open a PR reverting the change (`git revert -m 1 MERGE_SHA` for a merge commit), run both checks again, and merge the revert normally. Do not force-push `main` or overwrite a published tag.

A passing gate means the bundled regression checks reproduced, not that the scanner is safe against all attacks. Independent external validation remains deferred to the final milestone.
