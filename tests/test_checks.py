"""Unit tests for MX, SPF, DMARC, DKIM, PTR audit checks and scoring."""

from __future__ import annotations

import base64
import unittest

from mailcheck.checks import (
    check_dkim,
    check_dmarc,
    check_mx,
    check_ptr,
    check_spf,
    count_spf_lookups,
    estimate_dkim_key_bits,
    normalize_domain,
    run_audit,
)
from mailcheck.dns import DNSRecord


class MockResolver:
    """In-memory DNS fixture resolver for deterministic offline unit tests."""

    def __init__(self, records: dict[tuple[str, str], list[DNSRecord]]) -> None:
        self._records = {(k[0].lower().rstrip("."), k[1].upper()): v for k, v in records.items()}

    def query(self, name: str, rtype: str) -> list[DNSRecord]:
        return list(self._records.get((name.lower().rstrip("."), rtype.upper()), []))


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _make_fake_rsa_spki_b64(bits: int) -> str:
    """Build a structurally valid ASN.1 DER SubjectPublicKeyInfo for an RSA key of `bits`."""
    modulus_bytes = b"\x00" + b"\x80" + b"\xab" * ((bits // 8) - 1)
    exponent_bytes = b"\x01\x00\x01"
    rsa_pub = _der_tlv(0x30, _der_tlv(0x02, modulus_bytes) + _der_tlv(0x02, exponent_bytes))
    alg_id = _der_tlv(0x30, b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00")
    bit_string = _der_tlv(0x03, b"\x00" + rsa_pub)
    spki = _der_tlv(0x30, alg_id + bit_string)
    return base64.b64encode(spki).decode("ascii")


class TestNormalizeDomain(unittest.TestCase):
    def test_variants(self) -> None:
        self.assertEqual(normalize_domain("Example.COM."), "example.com")
        self.assertEqual(normalize_domain("https://Example.com/path"), "example.com")
        self.assertEqual(normalize_domain("user@mail.example.com"), "mail.example.com")
        with self.assertRaises(ValueError):
            normalize_domain("localhost")
        with self.assertRaises(ValueError):
            normalize_domain("   ")


class TestMXCheck(unittest.TestCase):
    def test_healthy_sorted_mx(self) -> None:
        resolver = MockResolver(
            {
                ("example.com", "MX"): [
                    DNSRecord("example.com", "MX", 300, "mx2.example.com", priority=20),
                    DNSRecord("example.com", "MX", 300, "mx1.example.com", priority=10),
                ],
                ("mx1.example.com", "A"): [DNSRecord("mx1.example.com", "A", 300, "192.0.2.1")],
                ("mx2.example.com", "AAAA"): [DNSRecord("mx2.example.com", "AAAA", 300, "2001:db8::2")],
            }
        )
        res = check_mx("example.com", resolver)
        self.assertEqual(res.status, "PASS")
        self.assertEqual(res.score, 25)
        self.assertEqual(res.data["records"][0]["host"], "mx1.example.com")
        self.assertEqual(res.data["records"][1]["host"], "mx2.example.com")

    def test_null_mx(self) -> None:
        resolver = MockResolver(
            {("example.com", "MX"): [DNSRecord("example.com", "MX", 300, ".", priority=0)]}
        )
        res = check_mx("example.com", resolver)
        self.assertEqual(res.status, "WARN")
        self.assertTrue(res.data["null_mx"])

    def test_missing_mx_with_and_without_a_fallback(self) -> None:
        resolver_a = MockResolver(
            {("example.com", "A"): [DNSRecord("example.com", "A", 300, "192.0.2.5")]}
        )
        res_a = check_mx("example.com", resolver_a)
        self.assertEqual(res_a.status, "WARN")

        res_empty = check_mx("example.com", MockResolver({}))
        self.assertEqual(res_empty.status, "FAIL")
        self.assertEqual(res_empty.score, 0)

    def test_unresolved_mx_host(self) -> None:
        resolver = MockResolver(
            {
                ("example.com", "MX"): [
                    DNSRecord("example.com", "MX", 300, "mx1.example.com", priority=10),
                    DNSRecord("example.com", "MX", 300, "dead.example.com", priority=20),
                ],
                ("mx1.example.com", "A"): [DNSRecord("mx1.example.com", "A", 300, "192.0.2.1")],
            }
        )
        res = check_mx("example.com", resolver)
        self.assertEqual(res.status, "WARN")
        self.assertEqual(res.data["unresolved"], ["dead.example.com"])


class TestSPFCheck(unittest.TestCase):
    def test_valid_spf_with_nested_includes(self) -> None:
        resolver = MockResolver(
            {
                ("example.com", "TXT"): [
                    DNSRecord(
                        "example.com",
                        "TXT",
                        300,
                        "v=spf1 include:_spf.example.com ip4:192.0.2.0/24 -all",
                    )
                ],
                ("_spf.example.com", "TXT"): [
                    DNSRecord("_spf.example.com", "TXT", 300, "v=spf1 a mx ip6:2001:db8::/32 ~all")
                ],
            }
        )
        res = check_spf("example.com", resolver)
        self.assertEqual(res.status, "PASS")
        self.assertEqual(res.score, 25)
        # include:_spf (1) + a (1) + mx (1) = 3; ip4/ip6/all do not count
        self.assertEqual(res.data["lookups"], 3)
        self.assertEqual(res.data["all_qualifier"], "-")

    def test_spf_exceeds_ten_lookup_limit(self) -> None:
        # 11 includes -> PermError (>10)
        includes = " ".join(f"include:s{i}.example.com" for i in range(11))
        records = {
            ("example.com", "TXT"): [
                DNSRecord("example.com", "TXT", 300, f"v=spf1 {includes} -all")
            ]
        }
        for i in range(11):
            records[(f"s{i}.example.com", "TXT")] = [
                DNSRecord(f"s{i}.example.com", "TXT", 300, "v=spf1 ip4:192.0.2.1 -all")
            ]
        res = check_spf("example.com", MockResolver(records))
        self.assertEqual(res.status, "FAIL")
        self.assertEqual(res.data["lookups"], 11)
        self.assertLessEqual(res.score, 5)

    def test_spf_duplicate_records(self) -> None:
        resolver = MockResolver(
            {
                ("example.com", "TXT"): [
                    DNSRecord("example.com", "TXT", 300, "v=spf1 mx -all"),
                    DNSRecord("example.com", "TXT", 300, "v=spf1 ip4:192.0.2.1 -all"),
                ]
            }
        )
        res = check_spf("example.com", resolver)
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(res.data["duplicate"])

    def test_spf_plus_all_and_question_all(self) -> None:
        res_plus = check_spf(
            "example.com",
            MockResolver(
                {("example.com", "TXT"): [DNSRecord("example.com", "TXT", 300, "v=spf1 +all")]}
            ),
        )
        self.assertEqual(res_plus.status, "FAIL")

        res_q = check_spf(
            "example.com",
            MockResolver(
                {("example.com", "TXT"): [DNSRecord("example.com", "TXT", 300, "v=spf1 mx ?all")]}
            ),
        )
        self.assertEqual(res_q.status, "WARN")

    def test_spf_redirect_and_loop_detection(self) -> None:
        resolver = MockResolver(
            {
                ("example.com", "TXT"): [
                    DNSRecord("example.com", "TXT", 300, "v=spf1 redirect=other.example.com")
                ],
                ("other.example.com", "TXT"): [
                    DNSRecord("other.example.com", "TXT", 300, "v=spf1 include:example.com -all")
                ],
            }
        )
        lookups, _trace, _warnings, has_loop = count_spf_lookups(
            "example.com", "v=spf1 redirect=other.example.com", resolver
        )
        self.assertEqual(lookups, 2)
        self.assertTrue(has_loop)
        res = check_spf("example.com", resolver)
        self.assertEqual(res.status, "FAIL")


class TestDMARCCheck(unittest.TestCase):
    def test_reject_with_rua(self) -> None:
        resolver = MockResolver(
            {
                ("_dmarc.example.com", "TXT"): [
                    DNSRecord(
                        "_dmarc.example.com",
                        "TXT",
                        300,
                        "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; "
                        "rua=mailto:dmarc@example.com; ruf=mailto:forensic@example.com",
                    )
                ]
            }
        )
        res = check_dmarc("example.com", resolver)
        self.assertEqual(res.status, "PASS")
        self.assertEqual(res.score, 25)
        self.assertEqual(res.data["policy"], "reject")
        self.assertEqual(res.data["subdomain_policy"], "reject")
        self.assertEqual(res.data["adkim"], "s")
        self.assertEqual(res.data["aspf"], "s")

    def test_none_policy_warns(self) -> None:
        resolver = MockResolver(
            {
                ("_dmarc.example.com", "TXT"): [
                    DNSRecord(
                        "_dmarc.example.com",
                        "TXT",
                        300,
                        "v=DMARC1; p=none; rua=mailto:dmarc@example.com",
                    )
                ]
            }
        )
        res = check_dmarc("example.com", resolver)
        self.assertEqual(res.status, "WARN")
        self.assertEqual(res.score, 15)

    def test_missing_dmarc_fails(self) -> None:
        res = check_dmarc("example.com", MockResolver({}))
        self.assertEqual(res.status, "FAIL")
        self.assertEqual(res.score, 0)

    def test_partial_pct_warns(self) -> None:
        resolver = MockResolver(
            {
                ("_dmarc.example.com", "TXT"): [
                    DNSRecord(
                        "_dmarc.example.com",
                        "TXT",
                        300,
                        "v=DMARC1; p=reject; pct=50; rua=mailto:dmarc@example.com",
                    )
                ]
            }
        )
        res = check_dmarc("example.com", resolver)
        self.assertEqual(res.status, "WARN")
        self.assertEqual(res.data["pct"], 50)


class TestDKIMCheck(unittest.TestCase):
    def test_rsa_key_bit_estimation(self) -> None:
        self.assertEqual(estimate_dkim_key_bits("rsa", _make_fake_rsa_spki_b64(2048)), 2048)
        self.assertEqual(estimate_dkim_key_bits("rsa", _make_fake_rsa_spki_b64(1024)), 1024)
        self.assertEqual(estimate_dkim_key_bits("rsa", _make_fake_rsa_spki_b64(512)), 512)
        ed25519_b64 = base64.b64encode(b"\x11" * 32).decode("ascii")
        self.assertEqual(estimate_dkim_key_bits("ed25519", ed25519_b64), 256)

    def test_dkim_2048_pass(self) -> None:
        key2048 = _make_fake_rsa_spki_b64(2048)
        resolver = MockResolver(
            {
                ("google._domainkey.example.com", "TXT"): [
                    DNSRecord(
                        "google._domainkey.example.com",
                        "TXT",
                        300,
                        f"v=DKIM1; k=rsa; p={key2048}",
                    )
                ]
            }
        )
        res = check_dkim("example.com", resolver)
        self.assertEqual(res.status, "PASS")
        self.assertEqual(res.score, 25)
        self.assertEqual(res.data["found"][0]["bits"], 2048)

    def test_dkim_1024_warns_and_revoked_fails(self) -> None:
        key1024 = _make_fake_rsa_spki_b64(1024)
        res_1024 = check_dkim(
            "example.com",
            MockResolver(
                {
                    ("s1._domainkey.example.com", "TXT"): [
                        DNSRecord(
                            "s1._domainkey.example.com",
                            "TXT",
                            300,
                            f"v=DKIM1; k=rsa; p={key1024}",
                        )
                    ]
                }
            ),
            selectors=["s1"],
        )
        self.assertEqual(res_1024.status, "WARN")
        self.assertEqual(res_1024.score, 18)

        res_revoked = check_dkim(
            "example.com",
            MockResolver(
                {
                    ("old._domainkey.example.com", "TXT"): [
                        DNSRecord("old._domainkey.example.com", "TXT", 300, "v=DKIM1; p=")
                    ]
                }
            ),
            selectors=["old"],
        )
        self.assertEqual(res_revoked.status, "FAIL")

    def test_dkim_missing_explicit_vs_autoprobe(self) -> None:
        empty = MockResolver({})
        self.assertEqual(check_dkim("example.com", empty, selectors=["custom"]).status, "FAIL")
        self.assertEqual(check_dkim("example.com", empty).status, "WARN")


class TestPTRAndAudit(unittest.TestCase):
    def test_ptr_fcrdns_pass_and_mismatch(self) -> None:
        resolver_ok = MockResolver(
            {
                ("10.2.0.192.in-addr.arpa", "PTR"): [
                    DNSRecord("10.2.0.192.in-addr.arpa", "PTR", 300, "mail.example.com")
                ],
                ("mail.example.com", "A"): [
                    DNSRecord("mail.example.com", "A", 300, "192.0.2.10")
                ],
            }
        )
        res_ok = check_ptr("192.0.2.10", resolver_ok)
        self.assertEqual(res_ok.status, "PASS")
        self.assertTrue(res_ok.data["fcrdns"])

        resolver_mismatch = MockResolver(
            {
                ("10.2.0.192.in-addr.arpa", "PTR"): [
                    DNSRecord("10.2.0.192.in-addr.arpa", "PTR", 300, "mail.example.com")
                ],
                ("mail.example.com", "A"): [
                    DNSRecord("mail.example.com", "A", 300, "192.0.2.99")
                ],
            }
        )
        res_bad = check_ptr("192.0.2.10", resolver_mismatch)
        self.assertEqual(res_bad.status, "WARN")
        self.assertFalse(res_bad.data["fcrdns"])

    def test_full_audit_perfect_score(self) -> None:
        key2048 = _make_fake_rsa_spki_b64(2048)
        resolver = MockResolver(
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
        report = run_audit("example.com", resolver, ip="192.0.2.10")
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        self.assertEqual(len(report.checks), 5)


if __name__ == "__main__":
    unittest.main()
