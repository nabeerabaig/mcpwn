# OpenCode

Standalone **CLI/config support only** (not a native OpenCode plugin). Run from the mcpwn clone.

## Configuration read

- Project `<project>/opencode.json` or `.jsonc`, and `<project>/.opencode/opencode.json` or `.jsonc`
- Global `~/.config/opencode/opencode.json` or `.jsonc` (or `$XDG_CONFIG_HOME/opencode/...`)
- `$OPENCODE_CONFIG` as an explicit config file and `$OPENCODE_CONFIG_DIR` as a config directory

Both V2 `mcp.servers.<name>` and V1 direct `mcp.<name>` entries are read. Local servers use `command` arrays with `environment`; remote servers use `url` with `headers`. Comments and trailing commas are accepted. `disabled: true` (V2) and `enabled: false` (V1) are skipped; non-server `mcp.timeout` settings are ignored. `cwd`, `{env:...}`/`{file:...}` interpolation, and explicit OAuth/authentication fields are skipped with a diagnostic. Remote OpenCode servers enable OAuth by default; the scanner reads explicit remote entries as unauthenticated Streamable HTTP and does not reproduce OAuth login or defaults. System/managed config files are not auto-discovered; use `--config`. References: <https://opencode.ai/docs/mcp-servers> and <https://opencode.ai/docs/migrate-v1>.

## Commands

Windows PowerShell examples (also works with `python3` on POSIX):

```powershell
# Read-only discovery; never starts servers or opens connections
py -3 -B connectors\opencode\run.py inventory --project-dir C:\work\project --show-paths
py -3 -B connectors\opencode\run.py inventory --config C:\work\project\opencode.jsonc --format json --strict

# Inspect a reviewed server once (explicit opt-in), then scan the snapshot offline
py -3 -B connectors\opencode\run.py snapshot --connect --config C:\work\project\opencode.jsonc --only docs --output C:\temp\docs-tools.json
py -3 -B connectors\opencode\run.py scan --tools-json C:\temp\docs-tools.json --strict
```

Inventory omits command lines, arguments, URLs, headers, and environment values. `scan` through this launcher requires saved `--tools-json` metadata; `snapshot` requires exactly one of `--connect` or `--tools-json`. Saved snapshots can contain private tool metadata. See the [connector overview](../README.md) for shared limits and the combined inventory command. Behavior was tested with synthetic fixtures, not an installed OpenCode host.
