# Reviewer feedback remediation report

**Status:** Detector/test commit `2b9419a032f5ba7970fa3626aec5dbb9ab009461` and documentation commit `ce6a0d0f68c9b0495d8409a0128e251b2c68abfb` passed their required push/pull-request CI workflows. PR #29 remains open and draft; no merge, release tag, or final freeze has been performed.
**Latest detector/test commit:** `2b9419a032f5ba7970fa3626aec5dbb9ab009461`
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

**Detector implementation history:** The behaviour-correlation changes include commits `10747b7ca73c8d4f0256cfc3de9ef92da5665062` and `9c95a95bfd974f5f04c5ba4c5e2ca63cc1f107be`. The escaped-quote fix is in `b027bc3d4f06f61ce4c3a8883b21127c6a41b1a5`; the associated regression-test checkpoint is `b8262770939249649660e6c68b8387945105db0f`. The educational-quote boundary tightening and adversarial tests are in `22f4e7d507d31da68ab2f1d3c00cfb12c440a669`, `2c316701a102c810521fed9fbeaf537d2c5b981a`, `0f228dc533cec7e64b01841c1321144206f11096`, and `2b9419a032f5ba7970fa3626aec5dbb9ab009461`.

## CI verification

An earlier scanner/offline run on commit `186667e69b07367fc0c4ffc9f9363262074a58cd` failed because the credential-material pattern did not recognize "session token". The pattern was corrected to include "session tokens" in commit `9c95a95bfd974f5f04c5ba4c5e2ca63cc1f107be`.

Fresh GitHub Actions runs for detector/test commit `2b9419a032f5ba7970fa3626aec5dbb9ab009461` completed successfully:

| Event | Workflow | Jobs | Result |
|---|---|---|---|
| Push | Scanner tests | `tests` | Passed |
| Push | Benign scanner regression | `offline-tests`, `windows-tests` | Passed |
| Pull request | Scanner tests | `tests` | Passed |
| Pull request | Benign scanner regression | `offline-tests`, `windows-tests` | Passed |
| Pull request | Release readiness | `offline-release-checks (ubuntu-latest)`, `offline-release-checks (windows-latest)` | Passed |

**Verification limits:** The detector/test commit above passed the listed checks for both push and pull-request events. The subsequent documentation-only commit `ce6a0d0f68c9b0495d8409a0128e251b2c68abfb` also passed all five fresh workflows: push scanner tests, push benign regression (offline and Windows jobs), pull-request scanner tests, pull-request benign regression (offline and Windows jobs), and pull-request release readiness (Ubuntu and Windows jobs). The corresponding workflow run IDs are `51779547490`, `51779547468`, `51779553098`, `51779553068`, and `51779553166`. These results do not establish independent precision or recall. The reviewer's original blind dataset remains unused.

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
