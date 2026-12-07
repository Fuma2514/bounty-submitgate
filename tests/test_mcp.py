import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bounty_submitgate.mcp import handle, serve


class TestMcp(unittest.TestCase):
    def test_initialize(self):
        r = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(r["result"]["serverInfo"]["name"], "bounty-submitgate")

    def test_tools_list(self):
        r = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in r["result"]["tools"]]
        self.assertEqual(names, ["check_mx", "check_attachments",
                                 "expected_value", "check_address", "run_gate"])

    def test_tools_call_ev(self):
        r = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "expected_value",
                               "arguments": {"reward": 750, "probability": 0.4,
                                             "hours": 6, "duplicate_risk": 0.2}}})
        out = json.loads(r["result"]["content"][0]["text"])
        self.assertEqual(out["expected_value"], 240.0)
        self.assertEqual(out["verdict"], "HUNT")

    def test_stdio_roundtrip(self):
        inp = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n" +
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        out = io.StringIO()
        self.assertEqual(serve(inp, out), 0)
        lines = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["result"], {})


if __name__ == "__main__":
    unittest.main()
