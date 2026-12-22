"""Find and parse MCP client configs."""
from __future__ import annotations

import json
import os
import platform
import re
import stat
from pathlib import Path

from .models import ServerSpec


def candidate_config_paths(project_dir: Path | None = None) -> list[Path]:
    home = Path.home()
    proj = project_dir or Path.cwd()
    paths = [
        proj / ".mcp.json",
        proj / ".cursor" / "mcp.json",
        proj / ".vscode" / "mcp.json",
        proj / ".windsurf" / "mcp_config.json",
        home / ".claude.json",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
    ]
    system = platform.system()
    if system == "Darwin":
        paths.append(home / "Library/Application Support/Claude/claude_desktop_config.json")
    elif system == "Windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            paths.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
    else:
        paths.append(home / ".config/Claude/claude_desktop_config.json")
    return paths


# Keep legacy discovery unchanged unless a client is selected explicitly.
CLIENTS = ("legacy", "gemini", "opencode", "hermes", "codex", "deepseek", "antigravity", "all")


def _env_path(name: str) -> Path | None:
    raw = os.environ.get(name)
    if raw and raw.strip():
        return Path(raw)
    return None


def client_paths(client: str, project_dir: Path | None = None) -> list[Path]:
    project = (project_dir or Path.cwd()).resolve()
    home = Path.home()
    xdg = _env_path("XDG_CONFIG_HOME") or home / ".config"
    codex = _env_path("CODEX_HOME") or home / ".codex"
    hermes = _env_path("HERMES_HOME") or home / ".hermes"
    opencode_override = _env_path("OPENCODE_CONFIG")
    opencode = _env_path("OPENCODE_CONFIG_DIR") or xdg / "opencode"
    deepseek = _env_path("DSH_HOME") or home / ".dsh"
    try:
        deepseek_profiles = sorted(deepseek.glob("profiles/*/cordis.patch.yml"))
    except OSError:
        deepseek_profiles = []
    paths = {
        "legacy": candidate_config_paths(project),
        "antigravity": [project / ".agents/mcp_config.json", home / ".gemini/config/mcp_config.json",
                        home / ".gemini/antigravity/mcp_config.json"],
        "gemini": [project / ".gemini/settings.json", home / ".gemini/settings.json"],
        "opencode": ([opencode_override] if opencode_override is not None else [])
        + [base / name for base in (project, project / ".opencode", opencode)
           for name in ("opencode.json", "opencode.jsonc")],
        "hermes": [hermes / "config.yaml"],
        "codex": [project / ".codex/config.toml", codex / "config.toml"],
        "deepseek": [project / "cordis.yml", project / "cordis.patch.yml",
                     deepseek / "cordis.patch.yml", *deepseek_profiles],
    }
    if client == "all":
        return list(dict.fromkeys(p for group in paths.values() for p in group))
    return paths[client]


def config_path_status(path: Path) -> str:
    """Return file, not a file, missing, or unavailable without reading contents."""
    try:
        info = path.stat()
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unavailable"
    return "file" if stat.S_ISREG(info.st_mode) else "not a file"


class ConfigError(ValueError):
    pass


# Match quoted strings before comments so URLs and strings remain untouched.
_JSONC = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/|,(?=\s*[}\]])')


def _jsonc_path(path: Path) -> bool:
    name = path.name.lower()
    return (path.suffix.lower() == ".jsonc" or name == "mcp_config.json"
            or name in ("opencode.json", "opencode.jsonc"))


def _is_antigravity_path(path: Path) -> bool:
    return (path.name.lower() == "mcp_config.json"
            and path.parent.name.lower() in {".agents", "config", "antigravity"})


def _is_deepseek_path(path: Path) -> bool:
    return path.name.lower() in {"cordis.yml", "cordis.yaml", "cordis.patch.yml", "cordis.patch.yaml"}


def _read(path: Path):
    raw = path.read_bytes()
    if not raw:
        raise ConfigError("config file is empty")
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        text = raw.decode("utf-32")
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    if not text.strip():
        raise ConfigError("config file contains no settings")
    suffix = path.suffix.lower()
    if suffix == ".toml":
        try:
            import tomllib
        except ImportError:
            raise ConfigError("TOML configs require Python 3.11 or newer") from None
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            line, column = getattr(exc, "lineno", None), getattr(exc, "colno", None)
            if line is None or column is None:
                match = re.search(r"at line (\d+), column (\d+)", str(exc))
                if match:
                    line, column = int(match.group(1)), int(match.group(2))
            if line is None or column is None:
                raise ConfigError("invalid TOML") from None
            raise ConfigError(f"invalid TOML at line {line}, column {column}") from None
    if suffix in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError:
            raise ConfigError("YAML configs require PyYAML (python -m pip install PyYAML)") from None
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            problem = getattr(exc, "problem", None) or ""
            reason = "invalid YAML"
            if "tag" in problem.lower() or "constructor" in problem.lower():
                reason += ": unsupported tag or expression"
            mark = getattr(exc, "problem_mark", None)
            if mark is not None:
                reason += f" at line {mark.line + 1}, column {mark.column + 1}"
            raise ConfigError(reason) from None
    if _jsonc_path(path):
        text = _JSONC.sub(
            lambda m: m[0] if m[0].startswith('"') or m[0] == ','
            else ''.join(c if c in '\r\n' else ' ' for c in m[0]), text)
        text = _JSONC.sub(lambda m: '' if m[0] == ',' else m[0], text)
    return json.loads(text)


def _contains_template(values: list[str]) -> bool:
    return any("{env:" in value or "{file:" in value or "${" in value for value in values)


def _looks_like_server_entry(cfg) -> bool:
    if not isinstance(cfg, dict):
        return False
    for key in ("type", "transport", "url", "serverUrl", "httpUrl", "sseUrl"):
        if isinstance(cfg.get(key), str):
            return True
    command = cfg.get("command")
    if isinstance(command, (str, list)):
        return True
    return isinstance(cfg.get("args"), list)


_AUTH_FIELDS = ("oauth", "oauthProviderType", "authProviderType", "bearer_token_env_var",
                "env_http_headers", "auth", "client_cert", "client_key", "identity_header", "scopes")


def _normalize(name, cfg, path, notes, *, client: str | None = None):
    def skip(reason):
        notes.append(f"{path}: {name}: {reason}")
        return None

    if not isinstance(cfg, dict):
        return skip("expected a server object")
    if cfg.get("enabled") is False or cfg.get("disabled") is True:
        return None
    is_antigravity = client == "antigravity" or _is_antigravity_path(path)
    is_gemini = client == "gemini" or (
        path.name.lower() == "settings.json" and path.parent.name.lower() == ".gemini")
    if is_antigravity and (cfg.get("httpUrl") or cfg.get("sseUrl")):
        return skip("Antigravity legacy httpUrl/sseUrl is not supported; use serverUrl for Streamable HTTP")
    kind = cfg.get("transport", cfg.get("type"))
    if kind not in (None, "local", "remote", "stdio", "http", "streamable-http", "streamableHttp", "sse"):
        return skip("unsupported transport")
    if kind == "sse":
        return skip("legacy SSE is not supported")
    command, url = cfg.get("command"), cfg.get("serverUrl") or cfg.get("httpUrl") or cfg.get("url")
    args = cfg.get("args", [])
    if isinstance(command, list):
        command, args = (command[0], command[1:]) if command else (None, [])
    if kind in ("remote", "http", "streamable-http", "streamableHttp"):
        command = None
    if kind in ("local", "stdio"):
        url = None
    if command and url:
        return skip("ambiguous command and URL")
    if command:
        env = cfg.get("environment", cfg.get("env", {}))
        if (not isinstance(command, str) or not isinstance(args, list)
                or not all(isinstance(arg, str) for arg in args) or not isinstance(env, dict)
                or not all(isinstance(key, str) for key in env)):
            return skip("invalid stdio command, arguments, or environment")
        if cfg.get("cwd") or cfg.get("env_vars"):
            return skip("client-specific cwd or environment inheritance is not supported")
        environment_id = cfg.get("environment_id")
        if environment_id not in (None, "", "local"):
            return skip("remote execution environments are not supported")
        if _contains_template([command, *args, *map(str, env.keys()), *map(str, env.values())]):
            return skip("client-specific interpolation is not supported")
        return ServerSpec(name=name, command=command, args=args, env=env, source=str(path))
    if url:
        headers = cfg.get("http_headers", cfg.get("headers", {}))
        if not isinstance(url, str) or not url.startswith(("http://", "https://")) or not isinstance(headers, dict):
            return skip("invalid HTTP URL or headers")
        if any(key in cfg and cfg[key] not in (None, False, "", {}, []) for key in _AUTH_FIELDS):
            return skip("client-managed authentication is not supported")
        if cfg.get("http_headers_helper") not in (None, "", [], {}):
            return skip("client-specific header helper is not supported")
        if _contains_template([url, *map(str, headers.keys()), *map(str, headers.values())]):
            return skip("client-specific interpolation is not supported")
        transport = "sse" if is_gemini and not cfg.get("httpUrl") else "http"
        if transport == "sse":
            return skip("legacy SSE is not supported")
        return ServerSpec(name=name, command="", transport=transport, url=url,
                          headers=headers, source=str(path))
    return skip("missing command or URL")


def _deepseek_plugins(entries, path, notes, depth=0):
    """Read literal MCP plugin entries; do not interpret patch selectors or scripts."""
    if not isinstance(entries, list) or depth > 32:
        notes.append(f"{path}: unsupported DeepSeek plugin list")
        return
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if "insert" in entry:
            yield from _deepseek_plugins(entry["insert"], path, notes, depth + 1)
        if entry.get("name") != "@deepseek-ai/dsh-mcp-client":
            continue
        if entry.get("enabled") is False or entry.get("disabled") is True:
            continue
        cfg = entry.get("config")
        if not isinstance(cfg, dict) or not isinstance(cfg.get("serverName"), str) or not cfg["serverName"]:
            notes.append(f"{path}: DeepSeek MCP entry is missing config.serverName")
            continue
        if cfg.get("transport") not in ("stdio", "streamable-http"):
            notes.append(f"{path}: unsupported or missing DeepSeek MCP transport")
            continue
        yield cfg["serverName"], cfg


def parse_config(path: Path, notes: list[str] | None = None, *, client: str | None = None) -> list[ServerSpec]:
    notes = [] if notes is None else notes
    try:
        data = _read(path)
    except ConfigError as exc:
        notes.append(f"{path}: {exc}")
        return []
    except json.JSONDecodeError as exc:
        notes.append(f"{path}: cannot read or parse config: invalid JSON at line {exc.lineno}, column {exc.colno}")
        return []
    except UnicodeDecodeError:
        notes.append(f"{path}: cannot read or parse config: unsupported or invalid text encoding")
        return []
    except OSError:
        notes.append(f"{path}: cannot read or parse config: file could not be read")
        return []
    except (ValueError, RecursionError):
        notes.append(f"{path}: cannot read or parse config")
        return []
    if isinstance(data, list) and path.suffix.lower() in (".yaml", ".yml"):
        if _is_deepseek_path(path) or client == "deepseek":
            entries = list(_deepseek_plugins(data, path, notes))
            if len({name for name, _ in entries}) != len(entries):
                notes.append(f"{path}: duplicate DeepSeek MCP serverName")
                return []
            return [spec for name, cfg in entries
                    if (spec := _normalize(name, cfg, path, notes, client=client)) is not None]
        notes.append(f"{path}: expected a config object")
        return []
    if not isinstance(data, dict):
        notes.append(f"{path}: expected a config object")
        return []
    blocks = []
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            blocks.append(data[key])
        elif key in data:
            notes.append(f"{path}: {key} must be an object")
    if "mcp" in data:
        mcp = data["mcp"]
        if isinstance(mcp, dict):
            nested = mcp.get("servers")
            v2_servers = False
            if isinstance(nested, dict) and not _looks_like_server_entry(nested):
                blocks.append(nested)
                v2_servers = True
            elif "servers" in mcp and not isinstance(nested, dict):
                notes.append(f"{path}: mcp.servers must be an object")
                v2_servers = True
            direct = {}
            for key, value in mcp.items():
                if key == "servers" and v2_servers:
                    continue
                if key == "timeout" and not _looks_like_server_entry(value):
                    continue
                direct[key] = value
            if direct:
                blocks.append(direct)
        else:
            notes.append(f"{path}: mcp must be an object")
    if "mcp_servers" in data:
        if isinstance(data["mcp_servers"], dict):
            blocks.append(data["mcp_servers"])
        else:
            notes.append(f"{path}: mcp_servers must be an object")
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project in projects.values():
            if isinstance(project, dict) and isinstance(project.get("mcpServers"), dict):
                blocks.append(project["mcpServers"])
    specs = []
    seen = set()
    for block in blocks:
        for name, cfg in block.items():
            name = str(name)
            if name in seen:
                continue
            seen.add(name)
            spec = _normalize(name, cfg, path, notes, client=client)
            if spec is not None:
                specs.append(spec)
    return specs


def discover(paths: list[Path] | None = None, project_dir: Path | None = None, *,
             client: str = "legacy", notes: list[str] | None = None) -> list[ServerSpec]:
    notes = [] if notes is None else notes
    out = []
    seen = set()
    for path in paths if paths is not None else client_paths(client, project_dir):
        status = config_path_status(path)
        if status != "file":
            if status == "missing":
                if paths is not None:
                    notes.append(f"{path}: config file not found")
            elif status == "not a file":
                notes.append(f"{path}: config path is not a regular file")
            else:
                notes.append(f"{path}: config file could not be accessed")
            continue
        for spec in parse_config(path, notes, client=client):
            key = (spec.name, spec.command, tuple(spec.args), spec.url)
            if key not in seen:
                seen.add(key)
                out.append(spec)
    return out
