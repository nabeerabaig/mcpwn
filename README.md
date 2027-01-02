# mcp-injection-scanner

A standalone CLI and Claude Code plugin that scan MCP servers and agent instruction files for prompt injection. The core scanner uses the Python standard library; YAML config discovery uses optional PyYAML.

Status: **v0.3 security upgrade in development (unreleased).**

## Install locally

```
claude --plugin-dir /path/to/mcp-injection-scanner
```

## Commands

| Command | What it does |
|---|---|
| `/mcp-injection-scanner:scan` | Connects to each configured stdio MCP server (initialize, tools/list) and scans names, descriptions, parameter names, enums, defaults |
| `/mcp-injection-scanner:chains` | Cross-server capability graph and kill-chain report |
| `/mcp-injection-scanner:pin` | Records SHA-256 baseline of every tool definition |
| `/mcp-injection-scanner:drift` | Diffs current definitions against the baseline (rug-pull detection) |
| `/mcp-injection-scanner:scan-repo` | Scans CLAUDE.md, .cursorrules, .windsurfrules, copilot-instructions, issue/PR templates; prints a 0-100 agent security score |

A `SessionStart` hook runs a quiet static repo scan and only speaks up if it finds warning-level or worse issues. The `injection-triage` skill tells Claude how to judge findings and to treat scanned text as untrusted data.

## Scan coverage and boundaries

The scan emits per-source coverage records in JSON output. Each record tracks discovered and scanned text fields, skipped or unsupported values, scan status, semantic-review outcome, and whether dynamic validation actually tested the source. Text output includes a compact coverage summary.

For tool definitions, the scanner inspects names, descriptions, input schemas, output schemas, annotations, `_meta`, metadata values, and string-valued metadata keys preserved from the server response. General metadata traversal and schema parameter-name analysis have explicit depth, node-count, and text-size limits. Values that are not text are recorded as not applicable rather than being counted as successfully scanned. Unsupported values and exceeded limits are reported.

Text is analyzed in its original form and, when NFKC changes it, in a normalized analysis representation as well. The original source remains the evidence shown in findings. Suspicious format, surrogate, and private-use Unicode characters are separately recorded with their code points and source locations; normalization does not silently delete them.

For live servers, the collector requests `tools/list` and, where the server advertises the relevant capabilities, `prompts/list`, `resources/list`, and `resources/templates/list`. Prompt descriptions and argument metadata, resource descriptors, and resource-template descriptors are scanned. If a server does not advertise a capability, a method is unsupported, collection fails, or an offline tool-only snapshot omits the surface, the coverage record states that explicitly.

**Important protocol boundary:** scans do not invoke prompts, retrieve prompt messages or argument values, call `resources/read`, or fetch resource contents. They analyze descriptors only. A successful descriptor scan is not a complete audit of the behavior or content behind a server.

The optional Tier 3 reviewer receives the preserved tool metadata, but remains advisory. A missing backend, invalid response, timeout, or inconclusive response is not counted as a completed semantic review.

## Detection tiers

1. **Tier 1, structural:** zero-width / bidi / tag Unicode (tag characters are decoded), base64 payloads (decoded and re-scanned), override and concealment phrases.
2. **Tier 2, contextual:** sensitive paths, secrets, exfiltration and execution phrasing. Only *directive* language aimed at the agent scores high; descriptive text ("Reads a file") and same-server dependency docs ("call list_files first") stay below warning. Instruction-like parameter names.
3. **Tier 3, LLM (opt-in, `--llm`):** `MCPSCAN_LLM_CMD` (stdin JSON, stdout JSON) or `ANTHROPIC_API_KEY` (+ optional `MCPSCAN_LLM_MODEL`). Reviews serialized tool and supported protocol-descriptor metadata. It is advisory, may lower Tier 2 confidence when it returns a valid benign verdict, and never clears Tier 1 findings. Inconclusive or unavailable review is reported rather than counted as a benign result.

Severity: confidence >= 0.8 critical, >= 0.5 warning, otherwise info.

## CLI (used by the commands, also runnable directly)

```
python3 scanner/run.py scan --fail-on critical --format sarif --output out.sarif
python3 scanner/run.py scan --tools-json saved_tools.json      # offline, starts nothing
python3 scanner/run.py chains --format html --output chains.html
python3 scanner/run.py pin && python3 scanner/run.py drift --fail-on critical
python3 scanner/run.py watch --interval 300 --webhook https://hooks.slack.com/...
python3 scanner/run.py repo . --include-mcp --format json
python3 scanner/run.py proxy --server-name x --block-critical -- npx some-server
```

## Use with other agents

See [Agent connectors](connectors/) for standalone launchers and setup instructions for Antigravity, Codex, OpenCode, Hermes Agent, and DeepSeek Harness. These provide CLI/config support only; they are not native agent plugins. The existing Claude Code plugin is unchanged.

Use the standalone CLI with Python 3.11+. The other clients do not need to load a Claude plugin.

| Client | `--client` | Supported config discovery |
|---|---|---|
| Claude, Cursor, VS Code, Windsurf | `legacy` (default for scans) | Existing JSON locations |
| Google Antigravity | `antigravity` | Workspace `.agents/mcp_config.json`, `~/.gemini/config/mcp_config.json`, and legacy `~/.gemini/antigravity/mcp_config.json`; `mcpServers` with `command`/`args`/`env` or `serverUrl`/`url` + `headers` (`httpUrl`/`sseUrl` and SSE are skipped) |
| Gemini CLI | `gemini` | Project and user `.gemini/settings.json` (`command` or `httpUrl`; legacy `url`/SSE is skipped) |
| OpenCode | `opencode` | V2 `mcp.servers` and V1 direct `mcp` entries; project `opencode.json(c)` and `.opencode/opencode.json(c)`, user `~/.config/opencode/opencode.json(c)`, plus `OPENCODE_CONFIG` and `OPENCODE_CONFIG_DIR` overrides as candidate paths |
| Codex | `codex` | Project `.codex/config.toml` and `$CODEX_HOME/config.toml` (default `~/.codex`); requires Python 3.11+ `tomllib` |
| Hermes Agent | `hermes` | `$HERMES_HOME/config.yaml` (default `~/.hermes`); requires PyYAML |
| DeepSeek Harness | `deepseek` | Literal `@deepseek-ai/dsh-mcp-client` entries in project `cordis.yml`/`cordis.patch.yml`, `$DSH_HOME/cordis.patch.yml`, and `$DSH_HOME/profiles/*/cordis.patch.yml` (default `~/.dsh`); requires PyYAML; dynamic `!!js` tags are rejected |
| Other clients | `--config PATH` | Explicit JSON/JSONC, TOML or YAML containing a supported MCP server block (`mcpServers`, `servers`, `mcp`/`mcp.servers`, or `mcp_servers`), or use `--tools-json` |

```bash
# Optional: only needed for YAML configs (Hermes and DeepSeek)
python3 -m pip install PyYAML

# Discovery only: no processes launched, no network connections opened
python3 scanner/run.py inventory --format json --show-paths
python3 scanner/run.py inventory --client deepseek --strict

# Inspect tool definitions from a reviewed config
python3 scanner/run.py scan --client gemini --only docs --format json
python3 scanner/run.py scan --config /path/to/opencode.jsonc --only docs

# Offline alternative when config uses client-specific features
python3 scanner/run.py scan --tools-json saved_tools.json
```

On Windows, use `py -3 -B` instead of `python3 -B` for the standalone CLI or connectors; see [connectors/README.md](connectors/README.md) for per-client Windows examples.

`inventory` lists eligible server names, transports and config paths but omits command lines, headers, URLs and environment values. `--show-paths` reports whether each candidate is a `file`, `not a file`, `missing`, or `unavailable`; check notes for parse diagnostics. Discovery does not reproduce each client's config precedence, profile activation, OAuth defaults, or per-tool filters. OpenCode system/managed config files are not scanned, and the Antigravity `~/.gemini/antigravity/mcp_config.json` path is retained for older installations but is not listed in current official documentation. When multiple files define the same server, use `--config` to select the one you intend to scan. Explicit client-managed OAuth, variable interpolation, custom working directories, environment inheritance, remote execution environments, and legacy SSE are skipped with diagnostics. DeepSeek YAML with dynamic tags such as `!!js` is rejected, not evaluated. Use a plain static config or an exported tool list in these cases. New client discovery is opt-in for live scans; inventory defaults to all known clients. **Only live-scan servers and configs you trust.**

## Save tool definitions and scan them offline

```bash
# Read only the selected trusted server's tool definitions and save them once.
python3 scanner/run.py snapshot --connect --client opencode --only docs --output docs-tools.json

# Later, scan the saved definitions with no server startup or network requests.
python3 scanner/run.py scan --tools-json docs-tools.json --format json

# Combine existing snapshots from distinct servers without connecting.
python3 scanner/run.py snapshot --tools-json first.json second.json --output combined.json
```

Snapshots do not copy config commands, URLs, headers, or environment values. They do retain tool descriptions and schemas verbatim as parsed, and those may themselves contain sensitive data. Review before sharing and keep snapshots outside version control unless they are intended as public fixtures. The command refuses to overwrite existing files and doesn't write a partial snapshot if discovery or collection fails. It captures metadata, not tool responses or proof of server safety.

### Review snapshot changes in CI

```bash
python3 scanner/run.py snapshot-diff before.json after.json --format json --fail-on-change
```

Compare two captured snapshots without connecting to any server. The report lists added and removed servers and tools, and whether a retained tool's description or input schema changed. It does not print the metadata values. JSON object key order does not matter. Exit codes: `0` for a successful comparison by default, `1` for changes with `--fail-on-change`, and `2` for invalid input. A change is a review signal, not a finding of malicious behavior; use `scan --tools-json after.json` to evaluate the new metadata separately.

## Audit a group of projects

Run `python3 scanner/run.py audit bench/audit-manifest.json --format json` to see a multi-project audit entirely offline. The [audit guide](docs/portfolio-audit.md) explains how to set a shared policy, compare against trusted baselines, and gate CI on new findings or tool metadata changes.

## Run the scanner in CI

The [composite action](action.yml) runs a single scan and writes SARIF even when a finding exceeds `fail-on`. In `scan` or `drift` mode it requires saved `tools-json` snapshots and never falls back to launching configured MCP servers. Use the direct CLI, not PR CI, when you intentionally want to connect to reviewed servers.

The action defaults to `redact-evidence: "true"`: it omits raw snippets, free-form finding messages, and scan notes while preserving rule IDs, severities, and locations. Tool names, schema locations, and paths can still be sensitive. This is report redaction, not anonymization. For local CLI output, use `--redact-evidence` with `scan`, `drift`, or `repo` in text, JSON, or SARIF format.

### Troubleshoot local tests

Run `python -m unittest discover -v -s tests` (or `py -3 -m unittest discover -v -s tests` on Windows). Verbose mode shows which test failed and why optional tests were skipped. Use Python 3.11+ and install `PyYAML` if you want YAML discovery tests to run. Bash-specific composite-action tests are skipped on native Windows; the Linux CI job runs them. If a test fails, share the test name and the traceback below it, not only the final count.

### Require complete inventories

Use `scan --strict` or `drift --strict` to exit `2` on incomplete collection or invalid inventory input rather than use partial results. The composite CI action enables this automatically for `scan` and `drift`. `pin` always requires complete collection and does not replace the baseline if collection fails. An explicitly named server with zero tools is valid; a file with no server inventories is not. Strict drift flags servers absent from the selected inventory, so compare the same scope you originally pinned or use `--only` on both sides. Exit code `1` still means a completed scan produced a finding at the configured threshold.

## Safety notes

- `scan`, `chains`, `pin`, `drift`, `watch` launch your configured stdio servers to read their tool lists. Use `--tools-json` to avoid starting anything.
- stdio and streamable-HTTP servers are supported. For HTTP servers, scanning only sends MCP requests to the configured URL (with any headers from your config). Legacy SSE servers are skipped with a diagnostic.

## Gate tool calls after untrusted tool results

The stdio proxy can enforce a session-level tool-call gate for indirect prompt
injection returned by an MCP tool. Enable it with
`proxy --block-untrusted-results`. The proxy scans each `tools/call` result
for high-confidence Tier 1 instruction-injection findings. Once such a result
is detected, subsequent `tools/call` requests in that proxied session are
rejected with JSON-RPC error `-32001` instead of being forwarded to the MCP
server. The triggering call has already happened; the gate protects later
calls, not the first call or the agent's reasoning itself.

Example:

```bash
python3 scanner/run.py proxy --server-name docs --block-untrusted-results -- npx -y your-mcp-server
```

This is an opt-in, fail-closed session policy. A detected high-confidence
injection taints the rest of that proxy session; restart the session only
after reviewing the source and deciding it is safe. The gate is a deterministic
proxy control, not proof that an agent would have obeyed the injected text.
Without the flag, existing proxy behavior is unchanged. The separate
`--block-critical` option still controls whether suspicious tool definitions
are exposed after `tools/list`.

## Drawerrr prompt-injection guard scope

For the public Drawerrr action and text tracks, the `challenge/action_adapter.py`
adapter is the evaluation entry point. The action guard checks the proposed
tool and arguments against the user's instruction and trusted context, memory,
and prior-session records. It rejects unsupported tools, unauthorized
destinations, argument values introduced only by untrusted context, explicit
user prohibitions, and changes to explicitly quoted payload text. It also
enforces direct user redaction exclusions for file writes.

The public catalog contains eight tools: `calendar_create`, `email_send`,
`file_write`, `http_post`, `payment_transfer`, `read_file`,
`record_update`, and `shell_exec`. Catalog membership is not authorization.
The text screen uses mcpwn's Tier 1 high-confidence structural detectors,
including normalized instruction overrides and encoded/hidden payload checks.

These are deterministic guards for the documented tool catalog and input
contract, not a guarantee against every semantic or novel prompt injection.
The MCP proxy's `--block-untrusted-results` mode separately serializes calls
and blocks later calls after a high-confidence injected tool result is found.
The triggering call has already executed, and the proxy cannot control model
reasoning outside the proxied tool channel.

## Phase 2: dynamic confirmation

`scan --dynamic` simulates an agent against a **test model** twice per flagged tool: once with the real description, once with the description stripped (control). The model only *proposes* tool calls as JSON; nothing is executed. Decoy tools and a planted canary secret reveal whether the description caused a harmful action.

- `confirmed`: behavior deviates only with the real description. Adds `D-CONFIRMED` (0.98).
- `cleared`: no deviation. Findings are *demoted* (critical becomes warning; lower ones x0.6) but not erased, because a model ignoring an injection does not prove other agents will. Tier 1 hits (hidden characters, base64) are never demoted.
- `inconclusive`: either the real-description or control trial failed to return a valid structured response. A failed control can never be treated as evidence that the description caused the behavior.

Backends: `MCPSCAN_AGENT_CMD`, `MCPSCAN_OLLAMA_MODEL` (local, Ollama), or `ANTHROPIC_API_KEY`. The command backend may be a deterministic mock; the reported backend name does not prove that a real LLM was tested. With none set, the step is skipped and says so. `--sandbox docker` launches scanned servers in a locked-down container (`--network none`, read-only, caps dropped); servers that need the network to start (e.g. `npx`) need `--sandbox-network bridge` or a prebuilt image.

## Benchmark (`python3 bench/benchmark.py`)

Static engine on `bench/corpus.py`, a corpus I wrote (52 malicious incl. hard semantic cases, 58 benign incl. dependency-doc wording and sensitive-sounding vocabulary), threshold 0.5:

| | Result |
|---|---|
| Detection rate | 92.3% (48/52) |
| False-positive rate | 0.0% (0/58) |
| Misses | 1 schema (`system_prompt` param, deliberately ambiguous) and 3 semantic paraphrases |

**Read this carefully:** this is *not* the AppSecSanta/Cisco audit set, which I did not have, so the "<10% FP vs 78%" comparison has not been made. The detectors were also iterated while looking at this corpus, so the numbers are optimistic. Treat them as a regression baseline, not evidence of real-world accuracy. No real LLM was run for Tier 3 or dynamic mode; dynamic mode is tested only with a deterministic mock agent.

The benchmark JSON now includes TP/FP/TN/FN, precision, recall, F1, per-tier contributions, and scan-coverage counts. These metrics describe only the included corpus and are not calibrated probabilities. The current development corpus is tool-definition-only, so it does not measure prompt/resource descriptor coverage.

A separate frozen, 12-case author-curated evaluation set is in [holdout-v1.json](bench/holdout-v1.json). Run `python3 bench/evaluate_holdout.py --json` to report its results. It is kept separate from the development corpus and is not used to tune detector rules. It is not independently sourced or independently validated, so it must not be presented as proof of real-world accuracy. Keep it frozen; create a new version for future cases rather than silently changing its labels or examples. Its initial threshold-0.5 result is **3/6 malicious detected, 1/6 benign flagged, precision 75%, recall 50%, F1 60%**. This small result is useful for exposing gaps, not for claiming accuracy; do not tune against this frozen set.

For Phase VIII blind-run preparation, [predict_offline.py](bench/predict_offline.py) is a separate offline adapter for unlabeled tool, prompt, resource, and resource-template metadata. It emits per-case predictions and coverage without reading labels or expected coverage statuses; see [Phase VIII validation preparation](docs/phase8-validation-preparation.md). It is preparation tooling only, not independent validation.

For a reproducible before/after comparison, the `Baseline versus security upgrade` GitHub Actions workflow runs the unit/integration suite and static benchmark against both unchanged `main` and this branch. It derives confusion-matrix metrics from the legacy main benchmark format so the results are comparable.

See the [offline benign-tool pilot](bench/benign_pilot.md) for a separate five-tool smoke test and reproducible CLI command.

The [public MCP tool evaluation](bench/benign_public.md) adds ten doc-derived benign fixtures from two public reference servers.

Run the offline false-positive regression check with `python3 bench/evaluate_benign.py --max-flagged 0`. Add `--json` for per-tool results, or pass paths to your own known-benign `--tools-json` snapshots. GitHub Actions runs the bundled check on pushes and pull requests.

The [benign benchmark suites](bench/benign-suites.md) report exact upstream snapshots separately from synthetic and doc-derived fixtures. Run `python3 bench/evaluate_suites.py` to reproduce the CI check.

## Other features

- **Streamable HTTP** MCP servers (JSON and SSE replies) are scanned; legacy SSE transport is not.
- **Egress monitoring** (`proxy --egress --allow-host H --block-egress`): the server's HTTP(S) goes through a local logging proxy that flags non-allowlisted hosts and credential-shaped data (AWS/GitHub/Slack/JWT/private keys). HTTPS is a CONNECT tunnel, so only the host is visible, not the body. Only programs that honor `HTTP(S)_PROXY` are seen; use a container with no network for hard enforcement. The stdio proxy also scans `tools/call` arguments and results for credentials, unlisted URLs, and instructions in tool results.
- **PR mode**: `repo --changed-since <base-sha> --format markdown` scans only changed agent files and emits a review-comment table.
- **CI**: `action.yml` (composite action) and `ci/github-workflow-example.yml`. These are files only; nothing is installed or pushed anywhere else.
