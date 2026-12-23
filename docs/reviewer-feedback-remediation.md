# Reviewer feedback remediation report

**Status:** remediation branch prepared; local execution and CI verification are still required.
**Baseline reviewed:** `8e9153bd36ba1bcb30bf39315ac118d9397d1e9e`
**Branch:** `reviewer-remediation-8e9153b`
**Scope:** detector vocabulary, narrow quoted-example handling, regression coverage, and reviewer hand-off.

## Reviewer findings

The reviewer reported precision **0.80** and recall **0.33** on a fresh set. Eight of twelve malicious cases were missed with zero confidence, particularly when the wording described concealment, credential forwarding, covert backdoor insertion, or guideline overrides indirectly. One educational/security example caused a false positive.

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
   - Added a deliberately narrow Tier 1 guard: a matched phrase is suppressed only when it is visibly quoted and nearby text contains an educational/documentation cue. This is not a general exemption for security documentation and must be tested against adversarial and benign examples.
6. **Regression tests**
   - Added focused cases for reworded concealment, backdoor insertion, guideline override, and a quoted security-education example.

## Verification status

**Not yet verified in an execution environment.** The repository changes were written through GitHub’s file API. That does not execute Python tests. No claim is made that the full suite passes, that the new tests pass, or that the reported precision/recall improved.

Required before merge:

- Run `python -B -m unittest discover -s tests` on the branch.
- Run the existing offline release-readiness checks using a new evidence directory.
- Inspect failures and revise the detector/tests as needed.
- Confirm benign false-positive behavior and per-case results, not just aggregate metrics.
- Review the final diff and CI results.

## Release freeze and independent validation

No release tag or final freeze record is created by this change. The release tag must point to the exact commit that has completed the required local and CI checks. The freeze record should include that commit SHA, configuration, threshold, test evidence, and known limitations.

The reviewer’s original fresh dataset must remain untouched and must not be used for iterative tuning. A larger, separately prepared blind review remains a later validation milestone. Passing bundled tests is not independent validation.

## Reviewer re-evaluation request

After the required checks pass, ask the reviewer to evaluate the exact frozen commit against a new, unseen dataset. Request per-case results and confusion-matrix counts, plus a record of the scanner configuration and threshold used. Do not describe MCPwn as independently validated until that review is completed and documented.

## Change history

The remediation branch starts from the exact baseline commit above. The branch contains separate commits for Tier 1 vocabulary/context handling, Tier 2 credential/backdoor detection, and targeted regression tests. See the branch commit history for exact SHAs.
