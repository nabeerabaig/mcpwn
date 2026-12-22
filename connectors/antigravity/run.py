"""Run the Google Antigravity connector without installing a plugin."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from launch import run

if __name__ == '__main__':
    raise SystemExit(run('antigravity'))
