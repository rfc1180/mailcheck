"""Unit tests for the mailcheck CLI and MCP stdio server."""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from mailcheck.cli import handle_request, main, serve_stdio
from tests.test_checks import MockResolver, healthy_resolver


class TestCLI(unittest.TestCase):
    def _run(self, argv: list[str], resolver: MockResolver) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv, resolver=resolver)
        return code, out.getvalue(), err.getvalue()

    def test_table_output_and_zero_exit(self) -> None:
        code, stdout, stderr = self._run(["example.com", "--ip", "192.0.2.10", "--no-color"], healthy_resolver())
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("Deliverability Score: 100/100 (A)", stdout)
        for tag in ("MX", "SPF", "DMARC", "DKIM", "PTR"):
            self.assertIn(f"[PASS] {tag}", stdout)

    def test_json_output(self) -> None:
        code, stdout, _ = self._run(["example.com", "--selector", "default", "--json"], healthy_resolver())
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual((payload["domain"], payload["score"], payload["grade"]), ("example.com", 100, "A"))
        self.assertEqual([c["name"] for c in payload["checks"]], ["MX", "SPF", "DMARC", "DKIM", "MTA-STS", "TLS-RPT"])

    def test_strict_and_min_score_exit_codes(self) -> None:
        warn_resolver = healthy_resolver(dmarc="v=DMARC1; p=none; rua=mailto:dmarc@example.com")
        self.assertEqual(self._run(["example.com", "--no-color"], warn_resolver)[0], 0)
        self.assertEqual(self._run(["example.com", "--strict", "--no-color"], warn_resolver)[0], 1)
        self.assertEqual(self._run(["example.com", "--min-score", "95", "--no-color"], warn_resolver)[0], 1)

    def test_invalid_arguments_return_2(self) -> None:
        code, _, stderr = self._run(["example.com", "--min-score", "150"], healthy_resolver())
        self.assertEqual(code, 2)
        self.assertIn("--min-score", stderr)

        code2, _, stderr2 = self._run(["notadomain"], healthy_resolver())
        self.assertEqual(code2, 2)
        self.assertIn("Invalid domain", stderr2)


class TestMCPServer(unittest.TestCase):
    def test_initialize_and_tools_list(self) -> None:
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "mailcheck")
        tools = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual([t["name"] for t in tools["result"]["tools"]], ["mailcheck_audit"])

    def test_mailcheck_audit_stdio(self) -> None:
        req = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "mailcheck_audit", "arguments": {"domain": "example.com", "selectors": ["default"]}},
        })
        out = io.StringIO()
        code = serve_stdio(io.StringIO(req + "\n"), out, resolver=healthy_resolver())
        self.assertEqual(code, 0)
        resp = json.loads(out.getvalue().strip())
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["domain"], "example.com")
        self.assertGreaterEqual(payload["score"], 80)


if __name__ == "__main__":
    unittest.main()
