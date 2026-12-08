"""Unit tests for the mailcheck CLI and MCP stdio server."""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from unittest import mock

from mailcheck.cli import handle_request, main, serve_stdio, should_use_color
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

    def test_quiet_output_pass_warn_and_fail(self) -> None:
        code, stdout, stderr = self._run(["example.com", "--quiet"], healthy_resolver())
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(stdout.strip(), "example.com 100/100 A PASS")

        warn_resolver = healthy_resolver(dmarc="v=DMARC1; p=none; rua=mailto:dmarc@example.com")
        code_w, out_w, _ = self._run(["example.com", "-q"], warn_resolver)
        self.assertEqual(code_w, 0)
        self.assertEqual(out_w.strip(), "example.com 90/100 A WARN")

        code_s, out_s, _ = self._run(["example.com", "--quiet", "--strict"], warn_resolver)
        self.assertEqual(code_s, 1)
        self.assertEqual(out_s.strip(), "example.com 90/100 A FAIL")

        code_m, out_m, _ = self._run(["example.com", "--quiet", "--min-score", "95"], warn_resolver)
        self.assertEqual(code_m, 1)
        self.assertEqual(out_m.strip(), "example.com 90/100 A FAIL")

    def test_no_color_env_and_tty_handling(self) -> None:
        class FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        tty = FakeTTY()
        non_tty = io.StringIO()
        self.assertTrue(should_use_color(no_color=False, stream=tty, env={}))
        self.assertTrue(should_use_color(no_color=False, stream=tty, env={"NO_COLOR": ""}))
        self.assertFalse(should_use_color(no_color=False, stream=tty, env={"NO_COLOR": "1"}))
        self.assertFalse(should_use_color(no_color=True, stream=tty, env={}))
        self.assertFalse(should_use_color(no_color=False, stream=non_tty, env={}))

        out_tty = FakeTTY()
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False):
            with contextlib.redirect_stdout(out_tty):
                code = main(["example.com"], resolver=healthy_resolver())
        self.assertEqual(code, 0)
        self.assertNotIn("\033[", out_tty.getvalue())

        out_colored = FakeTTY()
        with mock.patch.dict(os.environ, {"NO_COLOR": ""}, clear=False):
            with contextlib.redirect_stdout(out_colored):
                code2 = main(["example.com"], resolver=healthy_resolver())
        self.assertEqual(code2, 0)
        self.assertIn("\033[", out_colored.getvalue())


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
