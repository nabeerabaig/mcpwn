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
        messages = []
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "fetch_document", "arguments": {"url": "https://example.test"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "fetch_document", "arguments": {"url": "https://example.test/next"}}},
        ]
        try:
            # Pipeline both tool calls before reading any response. The gate must
            # inspect call 1's result before allowing call 2 to reach the server.
            proxy.stdin.write("".join(json.dumps(item) + "\n" for item in requests))
            proxy.stdin.flush()
            messages = [json.loads(proxy.stdout.readline()) for _ in requests]
            proxy.stdin.close()
            stderr = proxy.stderr.read()
            proxy.wait(timeout=15)
        finally:
            if proxy.poll() is None:
                proxy.kill()
        return proxy.returncode, messages, stderr


    def test_gate_blocks_subsequent_call_after_injected_result(self):
        code, messages, stderr = self.run_proxy(True)
        self.assertEqual(code, 0, stderr)
        by_id = {message["id"]: message for message in messages}
        self.assertEqual(set(by_id), {1, 2, 3})
        self.assertIn("result", by_id[2])
        self.assertIn("error", by_id[3])
        self.assertEqual(by_id[3]["error"]["code"], -32001)
        self.assertIn("subsequent tools/call", stderr)

    def test_gate_is_opt_in_and_default_proxy_preserves_calls(self):
        code, messages, stderr = self.run_proxy(False)
        self.assertEqual(code, 0, stderr)
        by_id = {message["id"]: message for message in messages}
        self.assertEqual(set(by_id), {1, 2, 3})
        self.assertIn("result", by_id[3])
        self.assertNotIn("error", by_id[3])


if __name__ == "__main__":
    unittest.main()
