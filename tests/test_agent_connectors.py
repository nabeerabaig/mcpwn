import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scanner'))
from mcpscan import discovery

HAS_YAML = importlib.util.find_spec('yaml') is not None
HAS_TOMLLIB = sys.version_info >= (3, 11)


def isolated_env(temp):
    env = os.environ.copy()
    root = Path(temp).resolve()
    home = root / 'home'
    home.mkdir(parents=True, exist_ok=True)
    for key in ('CODEX_HOME', 'HERMES_HOME', 'DSH_HOME', 'OPENCODE_CONFIG',
                'OPENCODE_CONFIG_DIR', 'XDG_CONFIG_HOME'):
        env.pop(key, None)
    env.update({
        'HOME': str(home),
        'USERPROFILE': str(home),
        'LOCALAPPDATA': str(home / 'AppData' / 'Local'),
        'APPDATA': str(home / 'AppData' / 'Roaming'),
        'XDG_CONFIG_HOME': str(home / '.config'),
    })
    return env


class ConnectorTests(unittest.TestCase):
    def invoke(self, agent, *args, env=None):
        return subprocess.run(
            [sys.executable, '-B', str(ROOT / 'connectors' / agent / 'run.py'), *args],
            capture_output=True, text=True, timeout=20, env=env,
        )

    def test_launcher_inventory_reads_each_config_format(self):
        configs = {
            'antigravity': ('mcp_config.json', '{"mcpServers":{"docs":{"serverUrl":"https://example.invalid/mcp"},'
                            '"oauth":{"serverUrl":"https://example.invalid/mcp","authProviderType":"google_credentials"}}}'),
            'codex': ('config.toml', '[mcp_servers.docs]\ncommand="not-a-real-command"'),
            'opencode': ('opencode.jsonc', '{"mcp":{"docs":{"type":"local","command":["not-a-real-command"]}}}'),
            'hermes': ('config.yaml', 'mcp_servers:\n  docs:\n    command: not-a-real-command\n'),
            'deepseek': ('cordis.patch.yml', "- insert:\n    - name: '@deepseek-ai/dsh-mcp-client'\n"
                         '      config: {serverName: docs, transport: stdio, command: not-a-real-command}\n'),
        }
        with tempfile.TemporaryDirectory() as temp:
            for name, (filename, text) in configs.items():
                if name in ('hermes', 'deepseek') and not HAS_YAML:
                    continue
                with self.subTest(name=name):
                    path = Path(temp) / filename
                    path.write_text(text, encoding='utf-8')
                    result = self.invoke(name, 'inventory', '--config', str(path), '--format', 'json')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    data = json.loads(result.stdout)
                    self.assertEqual([row['name'] for row in data['servers']], ['docs'])
                    if name == 'antigravity':
                        self.assertEqual(data['servers'][0]['transport'], 'http')
                        self.assertIn('authentication', data['notes'][0])

    def test_launcher_cannot_override_fixed_client(self):
        if not HAS_TOMLLIB:
            self.skipTest('requires tomllib')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'config.toml'
            path.write_text('[mcp_servers.docs]\ncommand = "not-a-real-command"\n', encoding='utf-8')
            result = self.invoke('codex', 'inventory', '--config', str(path),
                                 '--client', 'antigravity', '--format', 'json')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([row['name'] for row in json.loads(result.stdout)['servers']], ['docs'])

    def test_antigravity_project_discovery_and_offline_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            project = root / 'project'
            config = project / '.agents/mcp_config.json'
            config.parent.mkdir(parents=True)
            config.write_text('{"mcpServers":{"test_docs":{"command":"not-a-real-command"}}}', encoding='utf-8')
            env = isolated_env(temp)
            result = self.invoke('antigravity', 'inventory', '--project-dir', str(project),
                                 '--show-paths', '--format', 'json', env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertIn(str(config), [s['source'] for s in data['servers']])
            self.assertEqual(data['config_paths'][0], {'path': str(config), 'status': 'file'})
            self.assertIn('missing', [row['status'] for row in data['config_paths'][1:]])
            self.assertEqual(self.invoke('antigravity', 'scan', env=env).returncode, 2)
            self.assertEqual(self.invoke('antigravity', 'scan', '--config', str(config), env=env).returncode, 2)
            no_snapshot = project / 'no-snapshot.json'
            self.assertEqual(self.invoke('antigravity', 'snapshot', '--config', str(config),
                                         '--output', str(no_snapshot), env=env).returncode, 2)
            self.assertFalse(no_snapshot.exists())
            snapshot = project / 'tools.json'
            snapshot.write_text('{"tools":[{"name":"lookup","description":"Look up an item."}]}', encoding='utf-8')
            self.assertEqual(self.invoke('antigravity', 'snapshot', '--connect', '--tools-json', str(snapshot),
                                         '--output', str(no_snapshot), env=env).returncode, 2)
            offline = project / 'offline.json'
            saved = self.invoke('antigravity', 'snapshot', '--tools-json', str(snapshot),
                                '--output', str(offline), env=env)
            self.assertEqual(saved.returncode, 0, saved.stderr)
            result = self.invoke('antigravity', 'scan', '--tools-json', str(offline),
                                 '--strict', '--format', 'json', env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['tools_scanned'], 1)

    def test_antigravity_accepts_windows_encoding_and_json_comments(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / 'config' / 'mcp_config.json'
            config.parent.mkdir()
            content = ('{\r\n // comment\r\n "mcpServers": {"docs": '
                       '{"serverUrl": "https://example.invalid/mcp",},},\r\n}')
            for encoding in ('utf-8-sig', 'utf-16', 'utf-32'):
                with self.subTest(encoding=encoding):
                    config.write_bytes(content.encode(encoding))
                    result = self.invoke('antigravity', 'inventory', '--config', str(config),
                                         '--format', 'json', '--strict')
                    self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                    self.assertEqual(json.loads(result.stdout)['servers'][0]['name'], 'docs')

    def test_antigravity_rejects_legacy_transports_and_skips_disabled(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / '.agents' / 'mcp_config.json'
            config.parent.mkdir()
            config.write_text(json.dumps({'mcpServers': {
                'http_legacy': {'httpUrl': 'https://example.invalid/mcp'},
                'sse_legacy': {'sseUrl': 'https://example.invalid/sse'},
                'off': {'serverUrl': 'https://example.invalid/mcp', 'disabled': True},
                'oauth': {'serverUrl': 'https://example.invalid/mcp', 'authProviderType': 'google_credentials'},
                'cwd': {'command': 'not-a-real-command', 'cwd': '.'},
                'valid': {'serverUrl': 'https://example.invalid/mcp'},
            }}), encoding='utf-8')
            result = self.invoke('antigravity', 'inventory', '--config', str(config), '--format', 'json')
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual([row['name'] for row in data['servers']], ['valid'])
            notes = '\n'.join(data['notes'])
            self.assertIn('httpUrl/sseUrl', notes)
            self.assertIn('authentication', notes)
            self.assertIn('cwd', notes)
            self.assertNotIn('off', [row['name'] for row in data['servers']])

    def test_invalid_config_diagnostic_reports_location_without_contents(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / 'mcp_config.json'
            config.write_text('{\n "private-text": }', encoding='utf-8')
            result = self.invoke('antigravity', 'inventory', '--config', str(config),
                                 '--format', 'json', '--strict')
            self.assertEqual(result.returncode, 1)
            self.assertIn('invalid JSON at line 2, column', result.stdout)
            self.assertNotIn('private-text', result.stdout)

    def test_invalid_toml_and_unreadable_paths_are_safe_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            bad_toml = root / 'config.toml'
            bad_toml.write_text('[mcp_servers.docs]\nurl = "https://example.invalid/private-token\n',
                                encoding='utf-8')
            result = self.invoke('codex', 'inventory', '--config', str(bad_toml),
                                 '--format', 'json', '--strict')
            self.assertEqual(result.returncode, 1)
            self.assertIn('invalid TOML', result.stdout)
            self.assertNotIn('private-token', result.stdout)
            folder = root / 'config-dir'
            folder.mkdir()
            missing = root / 'absent.json'
            bad_encoding = root / 'bad-encoding.json'
            bad_encoding.write_bytes(b'\xff\xfe\x00\xd8')
            result = self.invoke('antigravity', 'inventory', '--config', str(folder), str(missing),
                                 str(bad_encoding), '--show-paths', '--format', 'json', '--strict')
            self.assertEqual(result.returncode, 1)
            data = json.loads(result.stdout)
            self.assertEqual([row['status'] for row in data['config_paths']],
                             ['not a file', 'missing', 'file'])
            notes = '\n'.join(data['notes'])
            self.assertIn('not a regular file', notes)
            self.assertIn('config file not found', notes)
            self.assertIn('text encoding', notes)

    def test_show_paths_distinguishes_empty_file_from_missing_config(self):
        with tempfile.TemporaryDirectory() as temp:
            empty = Path(temp) / 'empty.json'
            empty.touch()
            absent = Path(temp) / 'absent.json'
            whitespace = Path(temp) / 'whitespace.json'
            whitespace.write_text(' \r\n\t', encoding='utf-8')
            result = self.invoke('antigravity', 'inventory', '--config', str(empty), str(absent),
                                 str(whitespace), '--show-paths', '--format', 'json', '--strict')
            self.assertEqual(result.returncode, 1)
            data = json.loads(result.stdout)
            self.assertEqual([row['status'] for row in data['config_paths']], ['file', 'missing', 'file'])
            self.assertIn('config file is empty', data['notes'][0])
            self.assertTrue(any('contains no settings' in note for note in data['notes']))

    def test_opencode_v2_v1_entries_and_project_opencode_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            project = root / 'project'
            config = project / '.opencode' / 'opencode.json'
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({
                'mcp': {
                    'servers': {
                        'v2local': {'type': 'local', 'command': ['not-a-real-command'],
                                    'environment': {'MODE': 'test'}},
                        'type': {'type': 'remote', 'url': 'https://example.invalid/mcp'},
                        'v2off': {'type': 'remote', 'url': 'https://example.invalid/mcp', 'disabled': True},
                        'v2oauth': {'type': 'remote', 'url': 'https://example.invalid/mcp',
                                    'oauth': {'client_id': 'id'}},
                        'v2interp': {'type': 'remote', 'url': 'https://example.invalid/{env:TOKEN}/mcp'},
                        'v2cwd': {'type': 'local', 'command': ['not-a-real-command'], 'cwd': '.'},
                        'v2bad': {'type': 'websocket', 'command': ['not-a-real-command']},
                    },
                    'timeout': {'startup': 1000},
                    'v1local': {'type': 'local', 'command': ['not-a-real-command']},
                    'v1off': {'type': 'local', 'command': ['not-a-real-command'], 'enabled': False},
                },
            }), encoding='utf-8')
            env = isolated_env(temp)
            result = self.invoke('opencode', 'inventory', '--project-dir', str(project),
                                 '--show-paths', '--format', 'json', env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual([row['name'] for row in data['servers']], ['v2local', 'type', 'v1local'])
            self.assertEqual(data['servers'][0]['source'], str(config))
            notes = '\n'.join(data['notes'])
            self.assertIn('authentication', notes)
            self.assertIn('interpolation', notes)
            self.assertIn('cwd', notes)
            self.assertIn('unsupported transport', notes)
            self.assertNotIn('timeout', [row['name'] for row in data['servers']])
            self.assertIn({'path': str(config), 'status': 'file'}, data['config_paths'])
            invalid = root / 'bad-opencode.json'
            invalid.write_text(json.dumps({'mcp': {'servers': ['secret-token']}}), encoding='utf-8')
            result = self.invoke('opencode', 'inventory', '--config', str(invalid),
                                 '--format', 'json', '--strict')
            self.assertEqual(result.returncode, 1)
            self.assertIn('mcp.servers must be an object', result.stdout)
            self.assertNotIn('secret-token', result.stdout)

    def test_codex_toml_entries_and_diagnostics(self):
        if not HAS_TOMLLIB:
            self.skipTest('requires tomllib')
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / 'config.toml'
            config.write_text('''[mcp_servers.docs]
url = "https://example.invalid/mcp?token=secret-token"
http_headers = { Authorization = "Bearer secret-token" }

[mcp_servers.local]
command = "not-a-real-command"
args = ["--token", "secret-token"]
env = { API_KEY = "secret-token" }

[mcp_servers.disabled]
command = "not-a-real-command"
enabled = false

[mcp_servers.unsupported]
command = "not-a-real-command"
cwd = "."
env_vars = ["HOME"]

[mcp_servers.auth]
url = "https://example.invalid/mcp"
auth = "oauth"

[mcp_servers.bearer]
url = "https://example.invalid/mcp"
bearer_token_env_var = "TOKEN"

[mcp_servers.helper]
url = "https://example.invalid/mcp"
http_headers_helper = ["helper"]
''', encoding='utf-8')
            result = self.invoke('codex', 'inventory', '--config', str(config), '--format', 'json')
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual([row['name'] for row in data['servers']], ['docs', 'local'])
            self.assertEqual([row['transport'] for row in data['servers']], ['http', 'stdio'])
            notes = '\n'.join(data['notes'])
            self.assertIn('cwd or environment inheritance', notes)
            self.assertIn('authentication', notes)
            self.assertIn('header helper', notes)
            self.assertNotIn('secret-token', result.stdout)

    @unittest.skipIf(HAS_YAML, 'PyYAML is installed')
    def test_yaml_dependency_diagnostic_when_pyyaml_missing(self):
        with tempfile.TemporaryDirectory() as temp:
            for agent, filename, text in (
                ('hermes', 'config.yaml', 'mcp_servers:\n  docs:\n    command: secret-token\n'),
                ('deepseek', 'cordis.patch.yml', "- name: '@deepseek-ai/dsh-mcp-client'\n"
                 '  config: {serverName: docs, transport: stdio, command: secret-token}\n'),
            ):
                with self.subTest(agent=agent):
                    path = Path(temp) / filename
                    path.write_text(text, encoding='utf-8')
                    result = self.invoke(agent, 'inventory', '--config', str(path),
                                         '--format', 'json', '--strict')
                    self.assertEqual(result.returncode, 1)
                    self.assertIn('require PyYAML', result.stdout)
                    self.assertNotIn('secret-token', result.stdout)

    @unittest.skipUnless(HAS_YAML, 'requires PyYAML')
    def test_hermes_yaml_entries_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / 'config.yaml'
            config.write_text('''mcp_servers:
  docs:
    command: "not-a-real-command"
    args: ["--token", "secret-token"]
    env:
      API_KEY: "secret-token"
  remote:
    url: "https://example.invalid/mcp?token=secret-token"
    headers:
      Authorization: "Bearer secret-token"
  disabled:
    command: "not-a-real-command"
    enabled: false
  sse:
    url: "https://example.invalid/sse"
    transport: sse
  oauth:
    url: "https://example.invalid/mcp"
    auth: oauth
  mtls:
    url: "https://example.invalid/mcp"
    client_cert: "/tmp/cert.pem"
  interp:
    command: "${BIN}"
  cwd:
    command: "not-a-real-command"
    cwd: "/tmp"
''', encoding='utf-8')
            result = self.invoke('hermes', 'inventory', '--config', str(config), '--format', 'json')
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual([row['name'] for row in data['servers']], ['docs', 'remote'])
            notes = '\n'.join(data['notes'])
            self.assertIn('legacy SSE', notes)
            self.assertIn('authentication', notes)
            self.assertIn('interpolation', notes)
            self.assertIn('cwd', notes)
            self.assertNotIn('secret-token', result.stdout)
            not_object = Path(temp) / 'list.yaml'
            not_object.write_text('- secret-token\n', encoding='utf-8')
            result = self.invoke('hermes', 'inventory', '--config', str(not_object),
                                 '--format', 'json', '--strict')
            self.assertEqual(result.returncode, 1)
            self.assertIn('expected a config object', result.stdout)
            self.assertNotIn('secret-token', result.stdout)

    @unittest.skipUnless(HAS_YAML, 'requires PyYAML')
    def test_deepseek_yaml_entries_diagnostics_and_dynamic_tags(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / 'cordis.patch.yml'
            config.write_text('''- insert:
    - name: another-plugin
      config: {serverName: ignored, command: ignored}
    - name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: docs
        transport: stdio
        command: "not-a-real-command"
        args: ["--token", "secret-token"]
        env: {API_KEY: "secret-token"}
    - name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: remote
        transport: streamable-http
        url: "https://example.invalid/mcp?token=secret-token"
        headers: {Authorization: "Bearer secret-token"}
    - name: '@deepseek-ai/dsh-mcp-client'
      disabled: true
      config: {serverName: off, transport: stdio, command: off}
    - name: '@deepseek-ai/dsh-mcp-client'
      config: {serverName: cwd, transport: stdio, command: x, cwd: /tmp}
    - name: '@deepseek-ai/dsh-mcp-client'
      config: {serverName: interp, transport: stdio, command: "${credential:TOKEN}"}
''', encoding='utf-8')
            result = self.invoke('deepseek', 'inventory', '--config', str(config), '--format', 'json')
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual([row['name'] for row in data['servers']], ['docs', 'remote'])
            self.assertEqual([row['transport'] for row in data['servers']], ['stdio', 'http'])
            notes = '\n'.join(data['notes'])
            self.assertIn('cwd', notes)
            self.assertIn('interpolation', notes)
            self.assertNotIn('secret-token', result.stdout)
            dynamic = Path(temp) / 'dynamic.yml'
            dynamic.write_text("- name: '@deepseek-ai/dsh-mcp-client'\n"
                               '  config: {serverName: dyn, transport: stdio, command: !!js process.env.SECRET}\n',
                               encoding='utf-8')
            result = self.invoke('deepseek', 'inventory', '--config', str(dynamic),
                                 '--format', 'json', '--strict')
            self.assertEqual(result.returncode, 1)
            self.assertIn('invalid YAML', result.stdout)
            self.assertNotIn('process.env.SECRET', result.stdout)

    def test_client_paths_match_documented_locations(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            project = root / 'project'
            project.mkdir()
            home = root / 'home'
            home.mkdir()
            patch_file = root / 'dsh' / 'profiles' / 'web' / 'cordis.patch.yml'
            patch_file.parent.mkdir(parents=True)
            patch_file.write_text('[]', encoding='utf-8')
            env = {
                'XDG_CONFIG_HOME': str(root / 'xdg'),
                'CODEX_HOME': str(root / 'codex'),
                'HERMES_HOME': str(root / 'hermes'),
                'DSH_HOME': str(root / 'dsh'),
                'OPENCODE_CONFIG': str(root / 'override.jsonc'),
                'OPENCODE_CONFIG_DIR': str(root / 'opencode-dir'),
            }
            with patch.dict(os.environ, env, clear=True), patch.object(Path, 'home', return_value=home):
                self.assertEqual(discovery.client_paths('antigravity', project), [
                    project / '.agents/mcp_config.json',
                    home / '.gemini/config/mcp_config.json',
                    home / '.gemini/antigravity/mcp_config.json',
                ])
                self.assertEqual(discovery.client_paths('opencode', project), [
                    root / 'override.jsonc',
                    project / 'opencode.json', project / 'opencode.jsonc',
                    project / '.opencode/opencode.json', project / '.opencode/opencode.jsonc',
                    root / 'opencode-dir/opencode.json', root / 'opencode-dir/opencode.jsonc',
                ])
                self.assertEqual(discovery.client_paths('codex', project), [
                    project / '.codex/config.toml', root / 'codex/config.toml',
                ])
                self.assertEqual(discovery.client_paths('hermes', project), [root / 'hermes/config.yaml'])
                self.assertEqual(discovery.client_paths('deepseek', project), [
                    project / 'cordis.yml', project / 'cordis.patch.yml',
                    root / 'dsh/cordis.patch.yml', patch_file,
                ])

    def test_combined_inventory_preserves_agent_and_file_grouping(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            project = root / 'project'
            project.mkdir()
            home = root / 'home'
            anti_project = project / '.agents/mcp_config.json'
            anti_project.parent.mkdir(parents=True)
            anti_project.write_text(json.dumps({'mcpServers': {
                'shared': {'command': 'not-a-real-command', 'args': ['secret-anti-project']},
                'anti': {'serverUrl': 'https://example.invalid/mcp?key=secret-anti'},
            }}), encoding='utf-8')
            anti_home = home / '.gemini/config/mcp_config.json'
            anti_home.parent.mkdir(parents=True)
            anti_home.write_text(json.dumps({'mcpServers': {
                'shared': {'serverUrl': 'https://example.invalid/mcp'},
            }}), encoding='utf-8')
            open_project = project / '.opencode/opencode.jsonc'
            open_project.parent.mkdir(parents=True)
            open_project.write_text('''{
                "mcp": {"servers": {
                    "shared": {"type": "local", "command": ["not-a-real-command"], // comment
                        "environment": {"KEY": "secret-open"}},
                    "open": {"type": "remote", "url": "https://example.invalid/mcp?key=secret-open"}
                }}
            }''', encoding='utf-8')
            codex_project = project / '.codex/config.toml'
            codex_project.parent.mkdir(parents=True)
            codex_project.write_text('''[mcp_servers.shared]
command = "not-a-real-command"
args = ["secret-codex"]

[mcp_servers.code]
url = "https://example.invalid/mcp?key=secret-codex"
''', encoding='utf-8')
            env = isolated_env(temp)
            result = subprocess.run(
                [sys.executable, '-B', str(ROOT / 'connectors/inventory_all.py'),
                 '--project-dir', str(project), '--client', 'antigravity',
                 '--client', 'opencode', '--client', 'codex', '--format', 'json'],
                capture_output=True, text=True, timeout=20, env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            clients = json.loads(result.stdout)['clients']
            self.assertEqual(list(clients), ['antigravity', 'opencode', 'codex'])
            anti_entries = {entry['path']: entry for entry in clients['antigravity']}
            self.assertEqual(anti_entries[str(anti_project)]['status'], 'present')
            self.assertEqual([s['name'] for s in anti_entries[str(anti_project)]['servers']], ['shared', 'anti'])
            self.assertEqual(anti_entries[str(anti_home)]['status'], 'present')
            self.assertEqual([s['name'] for s in anti_entries[str(anti_home)]['servers']], ['shared'])
            legacy = home / '.gemini/antigravity/mcp_config.json'
            self.assertEqual(anti_entries[str(legacy)]['status'], 'missing')
            open_entries = {entry['path']: entry for entry in clients['opencode']}
            self.assertEqual(open_entries[str(open_project)]['status'], 'present')
            self.assertEqual([s['name'] for s in open_entries[str(open_project)]['servers']], ['shared', 'open'])
            codex_entries = {entry['path']: entry for entry in clients['codex']}
            self.assertEqual(codex_entries[str(codex_project)]['status'], 'present')
            self.assertEqual([s['name'] for s in codex_entries[str(codex_project)]['servers']], ['shared', 'code'])
            self.assertNotIn('secret-', result.stdout)

    def test_combined_inventory_config_override_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            project = root / 'project'
            project.mkdir()
            discovered = project / '.opencode/opencode.json'
            discovered.parent.mkdir(parents=True)
            discovered.write_text('{"mcp":{"servers":{"ignored":{"type":"local","command":["x"]}}}}',
                                  encoding='utf-8')
            explicit = root / 'explicit.json'
            explicit.write_text('{"mcp":{"servers":{"chosen":{"type":"local","command":["x"]}}}}',
                                encoding='utf-8')
            env = isolated_env(temp)
            command = [sys.executable, '-B', str(ROOT / 'connectors/inventory_all.py'),
                       '--project-dir', str(project), '--format', 'json', '--strict']
            result = subprocess.run([*command, '--client', 'opencode', '--config', str(explicit)],
                                    capture_output=True, text=True, timeout=20, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            entries = json.loads(result.stdout)['clients']['opencode']
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]['path'], str(explicit))
            self.assertEqual([s['name'] for s in entries[0]['servers']], ['chosen'])
            self.assertEqual(subprocess.run([*command, '--config', str(explicit)], capture_output=True,
                                            text=True, timeout=20, env=env).returncode, 2)
            self.assertEqual(subprocess.run([*command, '--client', 'opencode', '--client', 'codex',
                                             '--config', str(explicit)], capture_output=True,
                                            text=True, timeout=20, env=env).returncode, 2)
            missing = root / 'missing.json'
            result = subprocess.run([*command, '--client', 'opencode', '--config', str(missing)],
                                    capture_output=True, text=True, timeout=20, env=env)
            self.assertEqual(result.returncode, 1)
            entry = json.loads(result.stdout)['clients']['opencode'][0]
            self.assertEqual(entry['status'], 'diagnostics')
            self.assertIn('config file not found', entry['notes'][0])
            folder = root / 'folder.json'
            folder.mkdir()
            result = subprocess.run([*command, '--client', 'opencode', '--config', str(folder)],
                                    capture_output=True, text=True, timeout=20, env=env)
            self.assertEqual(result.returncode, 1)
            entry = json.loads(result.stdout)['clients']['opencode'][0]
            self.assertEqual(entry['status'], 'diagnostics')
            self.assertIn('not a regular file', entry['notes'][0])
            empty = root / 'empty.json'
            empty.touch()
            result = subprocess.run([*command, '--client', 'opencode', '--config', str(empty)],
                                    capture_output=True, text=True, timeout=20, env=env)
            self.assertEqual(result.returncode, 1)
            entry = json.loads(result.stdout)['clients']['opencode'][0]
            self.assertIn('config file is empty', entry['notes'][0])
            malformed = root / 'malformed.json'
            malformed.write_text('{"mcp": {"servers": {"x": secret-token', encoding='utf-8')
            result = subprocess.run([*command, '--client', 'opencode', '--config', str(malformed)],
                                    capture_output=True, text=True, timeout=20, env=env)
            self.assertEqual(result.returncode, 1)
            entry = json.loads(result.stdout)['clients']['opencode'][0]
            self.assertEqual(entry['status'], 'diagnostics')
            self.assertIn('invalid JSON', entry['notes'][0])
            self.assertNotIn('secret-token', result.stdout)

    def test_unreadable_config_is_reported_without_exception_or_secret(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'mcp_config.json'
            path.write_text('{}', encoding='utf-8')
            notes = []
            with patch.object(Path, 'read_bytes', side_effect=PermissionError('secret-token')):
                specs = discovery.parse_config(path, notes, client='antigravity')
            self.assertEqual(specs, [])
            self.assertIn('file could not be read', notes[0])
            self.assertNotIn('secret-token', notes[0])

    def test_read_only_inventory_and_offline_scan_never_spawn_or_connect(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            marker = root / 'spawned.txt'
            server = socket.socket()
            server.bind(('127.0.0.1', 0))
            server.listen(1)
            port = server.getsockname()[1]
            stop = threading.Event()
            accepted = threading.Event()

            def watch():
                server.settimeout(0.05)
                while not stop.is_set():
                    try:
                        conn, _ = server.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    accepted.set()
                    conn.close()

            thread = threading.Thread(target=watch, daemon=True)
            thread.start()
            try:
                config = root / 'mcp_config.json'
                config.write_text(json.dumps({'mcpServers': {
                    'local': {'command': sys.executable, 'args': [
                        '-c', f"open({str(marker)!r}, 'w').write('spawned')"]},
                    'remote': {'serverUrl': f'http://127.0.0.1:{port}/mcp'},
                }}), encoding='utf-8')
                env = isolated_env(temp)
                inventory = self.invoke('antigravity', 'inventory', '--config', str(config),
                                        '--format', 'json', env=env)
                self.assertEqual(inventory.returncode, 0, inventory.stderr)
                self.assertEqual([row['name'] for row in json.loads(inventory.stdout)['servers']],
                                 ['local', 'remote'])
                combined = subprocess.run(
                    [sys.executable, '-B', str(ROOT / 'connectors/inventory_all.py'),
                     '--client', 'antigravity', '--config', str(config), '--format', 'json'],
                    capture_output=True, text=True, timeout=20, env=env,
                )
                self.assertEqual(combined.returncode, 0, combined.stderr)
                self.assertEqual([row['name'] for row in json.loads(combined.stdout)
                                  ['clients']['antigravity'][0]['servers']], ['local', 'remote'])
                self.assertEqual(self.invoke('antigravity', 'scan', '--config', str(config),
                                             '--format', 'json', env=env).returncode, 2)
                self.assertEqual(self.invoke('antigravity', 'snapshot', '--config', str(config),
                                             '--output', str(root / 'no.json'), env=env).returncode, 2)
                snapshot = root / 'tools.json'
                snapshot.write_text('{"tools":[{"name":"lookup","description":"Look up an item."}]}',
                                    encoding='utf-8')
                self.assertEqual(self.invoke('antigravity', 'snapshot', '--connect', '--tools-json',
                                             str(snapshot), '--output', str(root / 'no2.json'),
                                             env=env).returncode, 2)
                offline = root / 'offline.json'
                saved = self.invoke('antigravity', 'snapshot', '--tools-json', str(snapshot),
                                    '--output', str(offline), env=env)
                self.assertEqual(saved.returncode, 0, saved.stderr)
                result = self.invoke('antigravity', 'scan', '--config', str(config),
                                     '--tools-json', str(offline), '--format', 'json', env=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)['tools_scanned'], 1)
                self.assertFalse(marker.exists())
                self.assertFalse(accepted.wait(0.1))
            finally:
                stop.set()
                server.close()
                thread.join(timeout=2)
