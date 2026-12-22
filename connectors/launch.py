"""Shared entry point for the standalone agent connectors."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def run(client: str) -> int:
    args = sys.argv[1:] or ['inventory']
    if args in (['--help'], ['-h']):
        print(f'{client} connector: inventory (default) | snapshot | scan')
        print('Run a subcommand with --help for options. Connector scans require --tools-json.')
        return 0
    command, *options = args
    if command not in ('inventory', 'snapshot', 'scan'):
        print('Choose inventory, snapshot, or scan.', file=sys.stderr)
        return 2
    # The underlying parser accepts abbreviations. The fixed client is placed
    # last so no user-supplied option can override the selected connector.
    if command == 'scan' and '--tools-json' not in options and not any(
            option.startswith('--tools-json=') for option in options):
        if options not in (['--help'], ['-h']):
            print('Connector scans require a saved --tools-json snapshot.', file=sys.stderr)
            return 2
    return subprocess.call([sys.executable, str(ROOT / 'scanner/run.py'), command,
                            *options, '--client', client])
