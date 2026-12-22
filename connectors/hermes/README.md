# Hermes Agent

Standalone **CLI/config support only** (not a native Hermes plugin). Run from the mcpwn clone.

## Configuration read

- `$HERMES_HOME/config.yaml` (default `~/.hermes/config.yaml`)
- `mcp_servers.<name>` with stdio `command`, `args`, `env` or HTTP `url`, `headers`.

Requires PyYAML. If it is not already available, install it where you run Python (`py -3 -m pip install PyYAML` on Windows) or use an exported `--tools-json` snapshot instead. `enabled: false` entries are skipped. `cwd`, `${VAR}`/`${env:VAR}` interpolation, `auth: oauth`, OAuth settings, client certificates, identity headers, `transport: sse` (legacy SSE), and other authentication fields are skipped with a diagnostic. Tool allow/deny lists and `lazy` behavior are not replicated. Reference: <https://hermes-agent.nousresearch.com/docs/user-guide/features/mcp>.

## Commands

Windows PowerShell examples (also works with `python3` on POSIX):

```powershell
# Read-only discovery; never starts servers or opens connections
py -3 -B connectors\hermes\run.py inventory --project-dir C:\work\project --show-paths
py -3 -B connectors\hermes\run.py inventory --config C:\Users\you\.hermes\config.yaml --format json --strict

# Inspect a reviewed server once (explicit opt-in), then scan the snapshot offline
py -3 -B connectors\hermes\run.py snapshot --connect --config C:\Users\you\.hermes\config.yaml --only docs --output C:\temp\docs-tools.json
py -3 -B connectors\hermes\run.py scan --tools-json C:\temp\docs-tools.json --strict
```

Inventory omits command lines, arguments, URLs, headers, and environment values. `scan` through this launcher requires saved `--tools-json` metadata; `snapshot` requires exactly one of `--connect` or `--tools-json`. Saved snapshots can contain private tool metadata. See the [connector overview](../README.md) for shared limits and the combined inventory command. Behavior was tested with synthetic fixtures, not an installed Hermes host.
