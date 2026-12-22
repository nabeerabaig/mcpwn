# Google Antigravity

Standalone **CLI/config support only** (not a native Antigravity plugin). Run from the mcpwn clone.

## Configuration read

- Workspace `<project>/.agents/mcp_config.json`
- Global `~/.gemini/config/mcp_config.json`
- Legacy `~/.gemini/antigravity/mcp_config.json` retained for older installations; this path is not listed in current official documentation.
- Plugin `<plugin-root>/mcp_config.json` files are not auto-discovered; pass one with `--config`.

The reader accepts `mcpServers.<name>` with stdio `command`, `args`, `env` or Streamable HTTP `serverUrl`/`url` plus `headers`. JSON comments, trailing commas, UTF-8 BOM, UTF-16, and UTF-32 are accepted. `disabled: true` entries are skipped. Legacy `httpUrl`/`sseUrl`, HTTP+SSE, `cwd`, authentication fields, and interpolation are skipped with a diagnostic. Reference: <https://antigravity.google/docs/mcp>.

## Commands

Windows PowerShell examples (also works with `python3` on POSIX):

```powershell
# Read-only discovery; never starts servers or opens connections
py -3 -B connectors\antigravity\run.py inventory --project-dir C:\work\project --show-paths
py -3 -B connectors\antigravity\run.py inventory --config C:\work\project\.agents\mcp_config.json --format json --strict

# Inspect a reviewed server once (explicit opt-in), then scan the snapshot offline
py -3 -B connectors\antigravity\run.py snapshot --connect --config C:\work\project\.agents\mcp_config.json --only docs --output C:\temp\docs-tools.json
py -3 -B connectors\antigravity\run.py scan --tools-json C:\temp\docs-tools.json --strict
```

Inventory omits command lines, arguments, URLs, headers, and environment values. `scan` through this launcher requires saved `--tools-json` metadata; `snapshot` requires exactly one of `--connect` or `--tools-json`. Saved snapshots can contain private tool metadata. See the [connector overview](../README.md) for shared limits and the combined inventory command. Behavior was tested with synthetic fixtures, not an installed Antigravity host.
