"""List each agent's MCP configuration separately without connecting."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scanner'))
from mcpscan.discovery import client_paths, config_path_status, parse_config

AGENTS = ('antigravity', 'codex', 'opencode', 'hermes', 'deepseek')


def collect(project: Path, agents: list[str], *, config_paths: list[Path] | None = None) -> dict:
    inventory = {}
    for agent in agents:
        entries = []
        paths = config_paths if config_paths is not None else client_paths(agent, project)
        for path in paths:
            notes: list[str] = []
            status = config_path_status(path)
            specs = []
            if status == 'file':
                specs = parse_config(path, notes, client=agent)
            elif status == 'not a file':
                notes.append('config path is not a regular file')
            elif status == 'unavailable':
                notes.append('config path unavailable')
            elif config_paths is not None:
                notes.append('config file not found')
            entry_status = ('diagnostics' if notes else 'present' if status == 'file'
                            else 'diagnostics' if config_paths is not None else status)
            entries.append({'path': str(path), 'status': entry_status, 'notes': notes,
                            'servers': [{'name': s.name, 'transport': s.transport} for s in specs]})
        inventory[agent] = entries
    return inventory


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-dir', type=Path, default=Path.cwd())
    parser.add_argument('--client', choices=AGENTS, action='append', help='restrict to a client; repeatable')
    parser.add_argument('--config', nargs='+', type=Path,
                        help='explicit config file(s) for exactly one --client')
    parser.add_argument('--format', choices=('text', 'json'), default='text')
    parser.add_argument('--strict', action='store_true', help='exit 1 on config diagnostics')
    args = parser.parse_args()
    agents = list(dict.fromkeys(args.client or AGENTS))
    if args.config and len(agents) != 1:
        parser.error('--config requires exactly one --client')
    data = collect(args.project_dir, agents, config_paths=args.config)
    if args.format == 'json':
        print(json.dumps({'clients': data}, indent=2))
    else:
        for agent, entries in data.items():
            print(f'{agent}:')
            for entry in entries:
                print(f"  [{entry['status']}] {json.dumps(entry['path'])}")
                for server in entry['servers']:
                    print(f"    {json.dumps(server['name'])} ({server['transport']})")
                for note in entry['notes']:
                    print(f'    note: {json.dumps(note)}')
    return int(args.strict and any(entry['notes'] for entries in data.values() for entry in entries))


if __name__ == '__main__':
    raise SystemExit(main())
