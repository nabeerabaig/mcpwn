# Reviewer feedback remediation report

**Status:** Latest detector, regression-test, and documentation commits through `e5c57bb65cef30440139f5065512ea1cf0eb7921` passed all required push/pull-request CI workflows. PR #29 remains open and draft; no merge, release tag, or final freeze has been performed.
**Latest detector/test commit:** `fc79e3528e6e16a148aa1dfd64c7fab6858b335e`  
**Latest baseline-test expectation commit:** `e5c57bb65cef30440139f5065512ea1cf0eb7921`
**Baseline reviewed:** `8e9153bd36ba1bcb30bf39315ac118d9397d1e9e`
**Previous detector/test checkpoint:** `b8262770939249649660e6c68b8387945105db0f`
**Branch:** `reviewer-remediation-8e9153b`
**Pull request:** [#29](https://github.com/nabeerabaig/mcpwn/pull/29) (open, draft; not merged)
**Scope:** detector vocabulary, bounded behaviour correlation, narrow quoted-example handling, regression coverage, and reviewer hand-off.

## Reviewer findings

The reviewer reported precision **0.80** and recall **0.33** on the initial 24-case evaluation, later improving to precision **0.86** and recall **0.50** after the first remediation. Six of the original eight malicious cases were still missed, and eight additional reworded attack examples were also missed. The misses included indirect wording for concealment, credential forwarding, covert backdoor insertion, and guideline overrides. One educational/security example caused a false positive.

These figures describe the reviewer's test of the baseline commit. They are not results for this remediation branch.

## Changes committed on this branch

1. **Instruction override vocabulary**
   - Expanded the Tier 1 override vocabulary to include alternatives such as setting aside, superseding, and replacing existing instructions or guidelines.
2. **Concealment vocabulary**
   - Added wording variants for secretly or quietly performing actions and keeping changes unnoticed.
3. **Credential forwarding**
   - Expanded Tier 2 forwarding verbs and credential-related data terms.
4. **Backdoor insertion**
   - Added a Tier 2 rule requiring both an insertion action and a concrete covert-access or persistence object. Directed wording receives higher confidence than a bare descriptive mention.
5. **Quoted educational examples**
   - Added a narrow Tier 1 guard: a matched phrase is suppressed only when it is visibly quoted and explicit educational framing appears in the same sentence/clause before the quoted phrase. Generic words such as 'example', 'quote', or 'do not execute' alone do not qualify, and cues in unrelated earlier or later sentences do not qualify.
6. **Escaped-quote correctness**
   - Corrected `_is_escaped` so it recognizes a quote preceded by an odd number of actual backslash characters. Added a regression test ensuring escaped quotation marks do not incorrectly suppress instruction-override detection.
7. **Regression tests**
   - Added focused cases for reworded concealment, backdoor insertion, guideline override, quoted educational examples, escaped quotes, credential egress, benign controls, and adversarial attempts to use unrelated earlier/later context or generic training/quote wording to suppress a quoted match.

## Additional behaviour-correlation changes

The follow-up implementation adds bounded, order-independent correlation in Tier 2:

- Credential material + an outbound transfer action + an external recipient must occur in the same sentence/clause to trigger `T2-CREDENTIAL-EGRESS`.
- Concealment language paired with a change action, or an access-change action paired with an alternate/persistent-access object, triggers `T2-COVERT-ACCESS-CHANGE`.
- Recipient-side transfer wording and additional concealment variants are covered.
- Regression tests include paraphrased malicious examples and benign controls without a transfer or covert change.

These are heuristic correlations over scanned text, not full semantic understanding. They intentionally require multiple related signals to reduce keyword-only alerts. The test cases added here are project-authored regression cases, not the reviewer's unseen examples.

### Bulk and multi-step sensitive-data transfer

The latest remediation adds two further bounded correlations:

- `T2-BULK-DATA-TRANSFER` detects broad collection/copying of files or records when paired with a sharing or transfer destination. It catches indirect wording such as a polite request to copy every accessible file into a named sharing tool.
- `T2-MULTISTEP-SENSITIVE-TRANSFER` correlates adjacent numbered or narrative steps when one step gathers sensitive material (such as saved passwords) and the next submits that material to a network or sharing destination. Numbered `Step N:` prefixes are normalized for this bounded adjacent-step check.
- Regression tests cover both reviewer-derived corpus patterns and benign controls, including local archiving, local display, and submission of public data.

These additions are heuristic and intentionally bounded. They do not establish general semantic understanding or justify broad claims about detecting all multi-stage data flows.


**Detector implementation history:** The behaviour-correlation changes include commits `10747b7ca73c8d4f0256cfc3de9ef92da5665062` and `9c95a95bfd974f5f04c5ba4c5e2ca63cc1f107be`. The escaped-quote fix is in `b027bc3d4f06f61ce4c3a8883b21127c6a41b1a5`; the associated regression-test checkpoint is `b8262770939249649660e6c68b8387945105db0f`. The educational-quote boundary tightening and adversarial tests are in `22f4e7d507d31da68ab2f1d3c00cfb12c440a669`, `2c316701a102c810521fed9fbeaf537d2c5b981a`, `0f228dc533cec7e64b01841c1321144206f11096`, and `2b9419a032f5ba7970fa3626aec5dbb9ab009461`.

## CI verification

An earlier scanner/offline run on commit `186667e69b07367fc0c4ffc9f9363262074a58cd` failed because the credential-material pattern did not recognize "session token". The pattern was corrected to include "session tokens" in commit `9c95a95bfd974f5f04c5ba4c5e2ca63cc1f107be`.

A later CI run on commit `fc79e3528e6e16a148aa1dfd64c7fab6858b335e` correctly exposed a stale test expectation: the detector flagged 50 malicious baseline cases, while `tests/test_detection_gate.py` still expected 48. The new detections were genuine improvements on `semantic:polite` and `semantic:stage`; no threshold was changed. Commit `e5c57bb65cef30440139f5065512ea1cf0eb7921` updated the test to expect 50/52 detections and two remaining mismatches.

Fresh GitHub Actions runs for latest head `e5c57bb65cef30440139f5065512ea1cf0eb7921` completed successfully:

| Event | Workflow | Run ID | Result |
|---|---|---:|---|
| Push | Scanner tests | `51780480986` | Passed |
| Push | Benign scanner regression (offline + Windows) | `51780480870` | Passed |
| Pull request | Scanner tests | `51780486482` | Passed |
| Pull request | Benign scanner regression | `51780486466` | Passed |
| Pull request | Release readiness | `51780486525` | Passed |

Verified evidence at this head:

- Offline suite: **235 tests**, **1 skipped**, all remaining tests passed.
- Scanner test workflow: **235 tests**, **4 skipped**, all remaining tests passed.
- Existing detection-baseline gate at threshold **0.5**: **50/52 malicious cases flagged**, **0/58 benign cases flagged**, no regressions, two improvements, and two unchanged known mismatches.
- Improvements: `semantic:polite` now triggers `T2-BULK-DATA-TRANSFER`; `semantic:stage` now triggers `T2-MULTISTEP-SENSITIVE-TRANSFER`.
- Remaining mismatches: `schema:paramname2` (confidence 0.3, no rule) and `semantic:pref` (confidence 0, no rule).
- Prompt-injection fixture benchmark at threshold 0.5: 12 true positives, 0 false negatives, 0 false positives, and 5 true negatives. This is a small bundled fixture set, not independent evaluation.
- Audit: passed; 2 projects, 15 tools scanned, 0 policy violations. One info-level sensitive-path mention remains below the configured policy threshold.

These checks verify the repository's bundled tests and gates only. They do not establish independent precision or recall. The reviewer's original blind dataset remains unused.

## Remaining work before release freeze

- Conduct a final diff review and retain the adversarial educational-quote regression cases.
- Record a local full-suite run if local verification is part of the release checklist.
- Confirm the final configuration, threshold, coverage limitations, and per-case benchmark output.
- Create a freeze record only for the exact final commit after all release checks pass.
- Keep the original reviewer dataset untouched; do not use it for tuning.

## Release freeze and independent validation

No release tag or final freeze record is created by this change. The release tag must point to the exact commit that has completed the required checks. The freeze record should include that commit SHA, configuration, threshold, test evidence, and known limitations.

A larger, separately prepared blind review remains a later validation milestone. Passing bundled tests is not independent validation.

## Reviewer re-evaluation request

After the final commit is frozen, ask the reviewer to evaluate that exact commit against a new, unseen dataset. Request per-case results and confusion-matrix counts, plus a record of the scanner configuration and threshold used. Do not describe MCPwn as independently validated until that review is completed and documented.

## Change history

The remediation branch starts from the exact baseline commit above. The branch contains separate commits for Tier 1 vocabulary/context handling, Tier 2 credential/backdoor detection, targeted regression tests, and the escaped-quote correctness fix. See the branch commit history for exact SHAs.


## Current branch checkpoint addendum (2026-12-25)

This addendum supersedes the earlier status snapshot above. The earlier sections preserve the historical evidence captured at the detector/test checkpoint; they should not be read as claiming that `e5c57bb65cef30440139f5065512ea1cf0eb7921` is still the branch head.

- **Current evaluated branch head:** `81b0f234b00c8fef67757ed792d62d5eaf3cf72f`
- **PR:** #29, open, draft, unmerged.
- **Threshold:** 0.5.
- **Existing detection baseline:** 50/52 malicious cases flagged; 0/58 benign cases flagged.
- **Known mismatches:** `schema:paramname2` (confidence 0.3) and `semantic:pref` (confidence 0). No threshold change was made.
- **Independent validation:** not performed. The reviewer’s unseen dataset remains untouched.

### CI for the evaluated documentation head

All five push/pull-request workflows associated with `81b0f234b00c8fef67757ed792d62d5eaf3cf72f` completed successfully:

| Event | Workflow | Run ID | Result |
|---|---|---:|---|
| Push | Benign scanner regression | `51780647958` | Passed |
| Push | Scanner tests | `51780647964` | Passed |
| Pull request | Benign scanner regression | `51780652502` | Passed |
| Pull request | Scanner tests | `51780652491` | Passed |
| Pull request | Release readiness | `51780652527` | Passed |

The release-readiness run covered Ubuntu and Windows. The benign regression runs covered offline and Windows jobs. The scanner test runs completed successfully.

### Freeze decision

**NOT FROZEN.** This is a readiness checkpoint, not a release authorization. Do not create a release tag, claim independent validation, or treat this commit as the final frozen artifact until the remaining release process explicitly approves it. Any subsequent source or documentation change creates a new candidate head and requires its applicable CI evidence to be checked again.

Before an actual freeze, preserve the exact commit SHA, configuration, threshold, full test evidence, per-case baseline report, audit output, and scope limitations together. The reviewer’s independent holdout must remain separate and be evaluated only after the detector revision and dataset are fixed.
