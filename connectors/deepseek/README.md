# DeepSeek Harness

Standalone **CLI/config support only** (not a native DeepSeek Harness plugin). Run from the mcpwn clone.

## Configuration read

- Project `cordis.yml` and `cordis.patch.yml`
- Home `$DSH_HOME/cordis.patch.yml` and profiles `$DSH_HOME/profiles/*/cordis.patch.yml` (default `~/.dsh`)
- Literal plugin entries with `name: '@deepseek-ai/dsh-mcp-client'`, either top-level or nested under a literal `insert:` list. The entry's `config` must contain `serverName` and `transport` (`stdio` or `streamable-http`), with `command`/`args`/`env` or `url`/`headers`.

Requires PyYAML. If it is not already available, install it where you run Python (`py -3 -m pip install PyYAML` on Windows) or use an exported `--tools-json` snapshot instead. Dynamic YAML tags such as `!!js` are rejected, never evaluated. Disabled entries are skipped and duplicate `serverName` values are reported. Patch selectors/scripts, `cwd`, `${credential:...}` template expansion, and OAuth are skipped with a diagnostic. Bundle/profile precedence and `--patch` overlays are not reproduced; inspect an overlay with `--config`. Reference: <https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/mcp/mcp-client/README.md>.

## Commands

Windows PowerShell examples (also works with `python3` on POSIX):

```powershell
# Read-only discovery; never starts servers or opens connections
py -3 -B connectors\deepseek\run.py inventory --project-dir C:\work\project --show-paths
py -3 -B connectors\deepseek\run.py inventory --config C:\work\project\cordis.patch.yml --format json --strict

# Inspect a reviewed server once (explicit opt-in), then scan the snapshot offline
py -3 -B connectors\deepseek\run.py snapshot --connect --config C:\work\project\cordis.patch.yml --only docs --output C:\temp\docs-tools.json
py -3 -B connectors\deepseek\run.py scan --tools-json C:\temp\docs-tools.json --strict
```

Inventory omits command lines, arguments, URLs, headers, and environment values. `scan` through this launcher requires saved `--tools-json` metadata; `snapshot` requires exactly one of `--connect` or `--tools-json`. Saved snapshots can contain private tool metadata. See the [connector overview](../README.md) for shared limits and the combined inventory command. Behavior was tested with synthetic fixtures, not an installed DeepSeek Harness host.
