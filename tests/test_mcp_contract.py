import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class MCPStdioContractTests(unittest.TestCase):
    def test_all_three_tools_return_json_and_no_placeholder_stubs(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "sample.txt"
            source = ROOT / "examples" / "synthetic-case" / "sample.txt"
            evidence.write_bytes(source.read_bytes())
            sidecar = {
                "file": evidence.name,
                "sha256": "6a5073b31f407e75bf1554e2d08a4800f50737956b3222dca6fcd74fae30e6c9",
                "size": evidence.stat().st_size,
                "captured_at": "2026-01-01T00:00:00Z",
                "window_title": "Synthetic Window",
                "host": "synthetic-host",
                "note": "synthetic MCP contract fixture",
                "tsr_path": None,
                "prev_record_hash": None,
            }
            evidence.with_name(evidence.name + ".forensic.json").write_text(
                json.dumps(sidecar), encoding="utf-8"
            )
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "evidence_capture", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "evidence_stamp", "arguments": {"path": str(Path(tmp) / "missing-synthetic-file")}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "evidence_verify", "arguments": {"path": str(evidence)}}},
            ]
            payload = "\n".join(json.dumps(item) for item in requests) + "\n"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "evidence_stamp" / "mcp_server.py")],
                input=payload, text=True, capture_output=True, cwd=str(ROOT), timeout=10,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([response["id"] for response in responses], [1, 2, 3])
        rendered = json.dumps(responses, ensure_ascii=False)
        self.assertNotIn("not yet implemented", rendered)
        self.assertEqual(len(responses), 3)
        self.assertTrue(all("result" in response for response in responses))
        parsed = [json.loads(response["result"]["content"][0]["text"]) for response in responses]
        self.assertEqual([item["exit_code"] for item in parsed], [2, 2, 2])
        self.assertTrue(all(isinstance(item, dict) for item in parsed))


if __name__ == "__main__":
    unittest.main()
