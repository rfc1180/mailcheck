import io
import json
import unittest

from mailcheck.mcp_server import handle_request, serve_stdio
from tests.test_cli import _healthy_resolver


class MailcheckMcpServerTests(unittest.TestCase):
    def test_initialize_and_tools_list(self):
        init = handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
        )
        self.assertEqual(init["result"]["serverInfo"]["name"], "mailcheck")
        tools = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertEqual(names, ["mailcheck_audit"])

    def test_mailcheck_audit_stdio(self):
        req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "mailcheck_audit",
                    "arguments": {"domain": "example.com", "selectors": ["default"]},
                },
            }
        )
        out = io.StringIO()
        code = serve_stdio(io.StringIO(req + "\n"), out, resolver=_healthy_resolver())
        self.assertEqual(code, 0)
        resp = json.loads(out.getvalue().strip())
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["domain"], "example.com")
        self.assertGreaterEqual(payload["score"], 80)


if __name__ == "__main__":
    unittest.main()
