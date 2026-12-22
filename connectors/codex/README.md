# Codex

Standalone **CLI/config support only** (not a native Codex plugin). Run from the mcpwn clone.

## Configuration read

- Project `<project>/.codex/config.toml` (Codex itself honors project scope only in trusted projects; the scanner does not check trust)
- Global `$CODEX_HOME/config.toml` (default `~/.codex/config.toml`)
- `[mcp_servers.<name>]` with stdio `command`, `args`, `env` or Streamable HTTP `url` plus `http_headers`.

Requires Python 3.11+ for the standard-library `tomllib` parser. `enabled = false` entries are skipped. `cwd`, `env_vars`, non-local `environment_id`, `auth`, `bearer_token_env_var`, `env_http_headers`, OAuth scopes, `http_headers_helper`, legacy SSE, and interpolation are skipped with a diagnostic. Tool filters and timeouts are not replicated. Reference: <https://developers.openai.com/codex/mcp/>.

## Commands

Windows PowerShell examples (also works with `python3` on POSIX):

```powershell
# Read-only discovery; never starts servers or opens connections
py -3 -B connectors\codex\run.py inventory --project-dir C:\work\project --show-paths
py -3 -B connectors\codex\run.py inventory --config C:\Users\you\.codex\config.toml --format json --strict

# Inspect a reviewed server once (explicit opt-in), then scan the snapshot offline
py -3 -B connectors\codex\run.py snapshot --connect --config C:\work\project\.codex\config.toml --only docs --output C:\temp\docs-tools.json
py -3 -B connectors\codex\run.py scan --tools-json C:\temp\docs-tools.json --strict
```

Inventory omits command lines, arguments, URLs, headers, and environment values. `scan` through this launcher requires saved `--tools-json` metadata; `snapshot` requires exactly one of `--connect` or `--tools-json`. Saved snapshots can contain private tool metadata. See the [connector overview](../README.md) for shared limits and the combined inventory command. Behavior was tested with synthetic fixtures, not an installed Codex host.
