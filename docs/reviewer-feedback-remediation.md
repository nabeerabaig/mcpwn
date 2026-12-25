# Reviewer feedback remediation report

**Status:** Detector changes at commit `9c95a95bfd974f5f04c5ba4c5e2ca63cc1f107be` passed scanner tests, offline regression tests, Windows regression tests, and release-readiness checks in GitHub Actions. The documentation-only follow-up commit does not change detector code.
**Baseline reviewed:** `8e9153bd36ba1bcb30bf39315ac118d9397d1e9e`
**Current follow-up commit:** `9c95a95bfd974f5f04c5ba4c5e2ca63cc1f107be`
**Branch:** `reviewer-remediation-8e9153b`
**Scope:** detector vocabulary, narrow quoted-example handling, regression coverage, and reviewer hand-off.

## Reviewer findings

The reviewer reported precision **0.80** and recall **0.33** on the initial 24-case evaluation, later improving to precision **0.86** and recall **0.50** after the first remediation. Six of the original eight malicious cases were still missed, and eight additional reworded attack examples were also missed. The misses included indirect wording for concealment, credential forwarding, covert backdoor insertion, and guideline overrides. One educational/security example caused a false positive.

These figures describe the reviewer’s test of the baseline commit. They are not results for this remediation branch.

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
   - Added a deliberately narrow Tier 1 guard: a matched phrase is suppressed only when it is visibly quoted and nearby text contains an educational/documentation cue. This is not a general exemption for security documentation and still needs broader adversarial and benign evaluation.
6. **Regression tests**
   - Added focused cases for reworded concealment, backdoor insertion, guideline override, and a quoted security-education example.

## Additional behaviour-correlation changes

The follow-up implementation adds bounded, order-independent correlation in Tier 2:

- Credential material + an outbound transfer action + an external recipient must occur in the same sentence/clause to trigger `T2-CREDENTIAL-EGRESS`.
- Concealment language paired with a change action, or an access-change action paired with an alternate/persistent-access object, triggers `T2-COVERT-ACCESS-CHANGE`.
- Recipient-side transfer wording and additional concealment variants are covered.
- Regression tests include paraphrased malicious examples and benign controls without a transfer or covert change.

These are heuristic correlations over scanned text, not full semantic understanding. They intentionally require multiple related signals to reduce keyword-only false positives. The test cases added here are project-authored regression cases, not the reviewer's unseen examples.

**Detector implementation commits:** `10747b7ca73c8d4f0256cfc3de9ef92da5665062` and `9c95a95bfd974f5f04c5ba4c5e2ca63cc1f107be`.

## CI verification

Earlier CI passed on commit `7a04870cadc2510df0a6b7b148cd5980fbeb1bc2`, but that result predates the behaviour-correlation follow-up and does not verify the current code.

On commit `186667e69b07367fc0c4ffc9f9363262074a58cd`, the scanner test and offline regression jobs failed because the new order-independent credential-egress test did not recognize the phrase "session token". The other newly added cases ran, and the bundled prompt-injection benchmark reported 12 true positives, 0 false negatives, 0 false positives, and 5 true negatives; this small bundled benchmark is not the reviewer’s independent dataset.

The cause was a vocabulary omission, not a CI environment issue. The credential-material pattern now explicitly includes "session tokens" in commit `9c95a95bfd974f5f04c5ba4c5e2ca63cc1f107be`. Fresh CI for that detector commit completed successfully: scanner tests passed on push and pull-request events; offline and Windows regression jobs passed on both events; and release-readiness checks passed on Ubuntu and Windows.

**Verification limits:** The detector follow-up commit passed the listed CI checks. The branch's later documentation-only commit records those results and does not alter scanner or test code. CI results do not establish independent precision or recall. The reviewer’s original blind dataset remains unused.

## Remaining work before release freeze

- Review the final detector diff, especially the educational-quote suppression boundary, for false-negative opportunities and unintended suppression.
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

The remediation branch starts from the exact baseline commit above. The branch contains separate commits for Tier 1 vocabulary/context handling, Tier 2 credential/backdoor detection, and targeted regression tests. See the branch commit history for exact SHAs.
