"""Unit tests for the mailcheck CLI."""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from mailcheck.cli import main
from mailcheck.dns import DNSRecord
from tests.test_checks import MockResolver, _make_fake_rsa_spki_b64


def _healthy_resolver() -> MockResolver:
    key2048 = _make_fake_rsa_spki_b64(2048)
    return MockResolver(
        {
            ("example.com", "MX"): [
                DNSRecord("example.com", "MX", 300, "mail.example.com", priority=10)
            ],
            ("mail.example.com", "A"): [
                DNSRecord("mail.example.com", "A", 300, "192.0.2.10")
            ],
            ("example.com", "TXT"): [
                DNSRecord("example.com", "TXT", 300, "v=spf1 mx -all")
            ],
            ("_dmarc.example.com", "TXT"): [
                DNSRecord(
                    "_dmarc.example.com",
                    "TXT",
                    300,
                    "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
                )
            ],
            ("default._domainkey.example.com", "TXT"): [
                DNSRecord(
                    "default._domainkey.example.com",
                    "TXT",
                    300,
                    f"v=DKIM1; k=rsa; p={key2048}",
                )
            ],
            ("10.2.0.192.in-addr.arpa", "PTR"): [
                DNSRecord("10.2.0.192.in-addr.arpa", "PTR", 300, "mail.example.com")
            ],
        }
    )


class TestCLI(unittest.TestCase):
    def _run(self, argv: list[str], resolver: MockResolver) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv, resolver=resolver)
        return code, out.getvalue(), err.getvalue()

    def test_table_output_and_zero_exit(self) -> None:
        code, stdout, stderr = self._run(
            ["example.com", "--ip", "192.0.2.10", "--no-color"],
            _healthy_resolver(),
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("Deliverability Score: 100/100 (A)", stdout)
        self.assertIn("[PASS] MX", stdout)
        self.assertIn("[PASS] SPF", stdout)
        self.assertIn("[PASS] DMARC", stdout)
        self.assertIn("[PASS] DKIM", stdout)
        self.assertIn("[PASS] PTR", stdout)

    def test_json_output(self) -> None:
        code, stdout, _ = self._run(
            ["example.com", "--selector", "default", "--json"],
            _healthy_resolver(),
        )
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["domain"], "example.com")
        self.assertEqual(payload["score"], 100)
        self.assertEqual(payload["grade"], "A")
        self.assertEqual([c["name"] for c in payload["checks"]], ["MX", "SPF", "DMARC", "DKIM"])

    def test_strict_and_min_score_exit_codes(self) -> None:
        # Resolver with DMARC p=none -> WARN, score < 100
        key2048 = _make_fake_rsa_spki_b64(2048)
        warn_resolver = MockResolver(
            {
                ("example.com", "MX"): [
                    DNSRecord("example.com", "MX", 300, "mail.example.com", priority=10)
                ],
                ("mail.example.com", "A"): [
                    DNSRecord("mail.example.com", "A", 300, "192.0.2.10")
                ],
                ("example.com", "TXT"): [
                    DNSRecord("example.com", "TXT", 300, "v=spf1 mx -all")
                ],
                ("_dmarc.example.com", "TXT"): [
                    DNSRecord(
                        "_dmarc.example.com",
                        "TXT",
                        300,
                        "v=DMARC1; p=none; rua=mailto:dmarc@example.com",
                    )
                ],
                ("default._domainkey.example.com", "TXT"): [
                    DNSRecord(
                        "default._domainkey.example.com",
                        "TXT",
                        300,
                        f"v=DKIM1; k=rsa; p={key2048}",
                    )
                ],
            }
        )
        # Non-strict passes (no FAIL)
        code, _, _ = self._run(["example.com", "--no-color"], warn_resolver)
        self.assertEqual(code, 0)
        # Strict fails on WARN
        code_strict, _, _ = self._run(["example.com", "--strict", "--no-color"], warn_resolver)
        self.assertEqual(code_strict, 1)
        # min-score 95 fails (score is 90)
        code_min, _, _ = self._run(["example.com", "--min-score", "95", "--no-color"], warn_resolver)
        self.assertEqual(code_min, 1)

    def test_invalid_arguments_return_2(self) -> None:
        code, _, stderr = self._run(["example.com", "--min-score", "150"], _healthy_resolver())
        self.assertEqual(code, 2)
        self.assertIn("--min-score", stderr)

        code2, _, stderr2 = self._run(["notadomain"], _healthy_resolver())
        self.assertEqual(code2, 2)
        self.assertIn("Invalid domain", stderr2)


if __name__ == "__main__":
    unittest.main()
