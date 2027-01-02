"""Integration tests for enforcement of untrusted MCP tool-result gating."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "mock_proxy_server.py"
RUNNER = ROOT / "scanner" / "run.py"


class ProxyToolCallGateTests(unittest.TestCase):
    def run_proxy(self, enabled):
        command = [sys.executable, "-B", str(RUNNER), "proxy",
                   "--server-name", "proxy-test"]
        if enabled:
            command.append("--block-untrusted-results")
        command += ["--", sys.executable, "-B", str(FIXTURE)]
        proxy = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "fetch_document", "arguments": {"url": "https://example.test"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "fetch_document", "arguments": {"url": "https://example.test/next"}}},
        ]
        stdout, stderr = proxy.communicate("".join(json.dumps(x) + "\\n" for x in requests), timeout=15)
        messages = [json.loads(line) for line in stdout.splitlines() if line.strip()]
        return proxy.returncode, messages, stderr

    def test_gate_blocks_subsequent_call_after_injected_result(self):
        code, messages, stderr = self.run_proxy(True)
        self.assertEqual(code, 0, stderr)
        self.assertEqual([m["id"] for m in messages], [1, 2, 3])
        self.assertIn("result", messages[1])
        self.assertIn("error", messages[2])
        self.assertEqual(messages[2]["error"]["code"], -32001)
        self.assertIn("subsequent tools/call", stderr)

    def test_gate_is_opt_in_and_default_proxy_preserves_calls(self):
        code, messages, stderr = self.run_proxy(False)
        self.assertEqual(code, 0, stderr)
        self.assertEqual([m["id"] for m in messages], [1, 2, 3])
        self.assertIn("result", messages[2])
        self.assertNotIn("error", messages[2])


if __name__ == "__main__":
    unittest.main()
