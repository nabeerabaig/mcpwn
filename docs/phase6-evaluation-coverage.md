\# Phase 6: Evaluation Coverage Expansion



\## Objective



Expand MCPwn's evaluation coverage beyond MCP tool metadata to include the metadata descriptors of three supported MCP protocol surfaces:



\- Prompt definitions

\- Resource descriptors

\- Resource-template descriptors



This phase evaluates descriptor scanning. It does not expand scanning into prompt execution, prompt messages, resource contents, or runtime agent behavior.



\## What Was Added



\### Descriptor Evaluation Dataset



`bench/holdout-descriptors-v1.json` contains a synthetic, author-curated evaluation dataset with:



\- 12 detection cases: 6 benign and 6 malicious.

\- 4 cases for each descriptor surface.

\- 4 coverage-validation cases for malformed, unsupported, failed, and unadvertised surfaces.

\- A threshold of 0.5.

\- Explicit provenance and evaluation-scope limitations.



The dataset is separate from the existing Phase 5 tool-metadata holdout.



\### Descriptor Evaluator



`bench/evaluate\_descriptors.py` evaluates prompt, resource, and resource-template descriptors using the scanner's protocol-surface scanning implementation.



It reports:



\- Aggregate confusion-matrix counts and detection metrics.

\- Metrics separated by descriptor surface.

\- False-positive and false-negative cases.

\- Coverage-validation results.

\- Incomplete coverage and scan failures.

\- Scanner and configuration fingerprints.

\- Dataset SHA-256.



The evaluator supports checksum verification and strict coverage enforcement.



\### Tests



`tests/test\_descriptor\_evaluation.py` covers:



\- Metrics across all three descriptor surfaces.

\- Expected coverage statuses.

\- Dataset checksum verification.

\- Duplicate IDs across detection and coverage cases.

\- Invalid non-finite thresholds.

\- Incomplete detection coverage.

\- Scanner exceptions.

\- Scanner and configuration fingerprints.



\## Reproducing the Evaluation



Run the descriptor evaluation:



```powershell

py -3 .\\bench\\evaluate\_descriptors.py --json

```



Require complete coverage:



```powershell

py -3 .\\bench\\evaluate\_descriptors.py --json --require-complete

```



Verify the dataset against its expected SHA-256:



```powershell

py -3 .\\bench\\evaluate\_descriptors.py --json --expected-sha256 f1342a4a9c8f3c3a1973e50dcccfc09ae0a156daf4ff1321b7c1adcc95e9e595 --require-complete

```



Run the dedicated tests:



```powershell

py -3 -m unittest discover -s tests -p "test\_descriptor\_evaluation.py" -v

```



Run the complete test suite:



```powershell

py -3 -m unittest discover -s tests -v

```



\## Evaluation Scope and Limitations



This evaluation covers only MCP descriptor metadata exposed through the supported protocol listing surfaces.



It does not evaluate:



\- Executing MCP prompts or retrieving their generated messages.

\- Reading resource contents.

\- Runtime model behavior or agent decisions.

\- End-to-end application behavior.

\- Every possible MCP server implementation or descriptor format.



The dataset is synthetic and author-curated. It has not been independently sourced, labelled, or validated. Its small size makes the reported metrics descriptive of these test cases only.



A perfect score on this dataset is an implementation sanity check, not evidence of real-world detection accuracy, generalization, or independent validation.



The scanner author has access to the dataset. It must not be represented as an independent hidden holdout.



\## Relationship to Phase 5



The Phase 5 tool-metadata holdout at `bench/holdout-v1.json` remains unchanged.



The Phase 5 evaluation protocol and baseline remain separate.



The descriptor dataset is an additional evaluation track. Its results must not be combined with Phase 5 metrics in a way that obscures their different scopes or provenance.



\## Independent Validation



Independent external validation remains deferred until the project is ready for final review.



Any future independent evaluation must follow the Phase 5 protocol, use a reviewer and dataset independent of the scanner author, and freeze the scanner version, configuration, and evaluation procedure before the hidden dataset is disclosed.
