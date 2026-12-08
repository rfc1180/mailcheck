"""Unit tests for MX, SPF, DMARC, DKIM, PTR audit checks and scoring."""

from __future__ import annotations

import base64
import unittest

from mailcheck.checks import (
    check_dkim,
    check_dmarc,
    check_mta_sts,
    check_mx,
    check_ptr,
    check_spf,
    check_tls_rpt,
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


def rr(name: str, rtype: str, value: str, priority: int | None = None) -> DNSRecord:
    return DNSRecord(name, rtype, 300, value, priority=priority)


def _der_tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        enc = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(enc)]) + enc
    return bytes([tag]) + length + value


def make_fake_rsa_spki_b64(bits: int) -> str:
    """Build a structurally valid ASN.1 DER SubjectPublicKeyInfo for an RSA key of `bits`."""
    modulus = b"\x00\x80" + b"\xab" * ((bits // 8) - 1)
    rsa_pub = _der_tlv(0x30, _der_tlv(0x02, modulus) + _der_tlv(0x02, b"\x01\x00\x01"))
    alg_id = _der_tlv(0x30, b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00")
    spki = _der_tlv(0x30, alg_id + _der_tlv(0x03, b"\x00" + rsa_pub))
    return base64.b64encode(spki).decode("ascii")


def healthy_resolver(dmarc: str = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com") -> MockResolver:
    return MockResolver({
        ("example.com", "MX"): [rr("example.com", "MX", "mail.example.com", 10)],
        ("mail.example.com", "A"): [rr("mail.example.com", "A", "192.0.2.10")],
        ("example.com", "TXT"): [rr("example.com", "TXT", "v=spf1 mx -all")],
        ("_dmarc.example.com", "TXT"): [rr("_dmarc.example.com", "TXT", dmarc)],
        ("default._domainkey.example.com", "TXT"): [rr("default._domainkey.example.com", "TXT", f"v=DKIM1; k=rsa; p={make_fake_rsa_spki_b64(2048)}")],
        ("10.2.0.192.in-addr.arpa", "PTR"): [rr("10.2.0.192.in-addr.arpa", "PTR", "mail.example.com")],
    })


class TestNormalizeDomain(unittest.TestCase):
    def test_variants(self) -> None:
        self.assertEqual(normalize_domain("Example.COM."), "example.com")
        self.assertEqual(normalize_domain("https://Example.com/path"), "example.com")
        self.assertEqual(normalize_domain("user@mail.example.com"), "mail.example.com")
        for bad in ("localhost", "   "):
            with self.assertRaises(ValueError):
                normalize_domain(bad)


class TestMXCheck(unittest.TestCase):
    def test_healthy_sorted_mx(self) -> None:
        res = check_mx("example.com", MockResolver({
            ("example.com", "MX"): [rr("example.com", "MX", "mx2.example.com", 20), rr("example.com", "MX", "mx1.example.com", 10)],
            ("mx1.example.com", "A"): [rr("mx1.example.com", "A", "192.0.2.1")],
            ("mx2.example.com", "AAAA"): [rr("mx2.example.com", "AAAA", "2001:db8::2")],
        }))
        self.assertEqual((res.status, res.score), ("PASS", 25))
        self.assertEqual([r["host"] for r in res.data["records"]], ["mx1.example.com", "mx2.example.com"])

    def test_null_mx(self) -> None:
        res = check_mx("example.com", MockResolver({("example.com", "MX"): [rr("example.com", "MX", ".", 0)]}))
        self.assertEqual(res.status, "WARN")
        self.assertTrue(res.data["null_mx"])

    def test_missing_mx_with_and_without_a_fallback(self) -> None:
        res_a = check_mx("example.com", MockResolver({("example.com", "A"): [rr("example.com", "A", "192.0.2.5")]}))
        self.assertEqual(res_a.status, "WARN")
        res_empty = check_mx("example.com", MockResolver({}))
        self.assertEqual((res_empty.status, res_empty.score), ("FAIL", 0))

    def test_unresolved_mx_host(self) -> None:
        res = check_mx("example.com", MockResolver({
            ("example.com", "MX"): [rr("example.com", "MX", "mx1.example.com", 10), rr("example.com", "MX", "dead.example.com", 20)],
            ("mx1.example.com", "A"): [rr("mx1.example.com", "A", "192.0.2.1")],
        }))
        self.assertEqual(res.status, "WARN")
        self.assertEqual(res.data["unresolved"], ["dead.example.com"])


class TestSPFCheck(unittest.TestCase):
    def test_valid_spf_with_nested_includes(self) -> None:
        res = check_spf("example.com", MockResolver({
            ("example.com", "TXT"): [rr("example.com", "TXT", "v=spf1 include:_spf.example.com ip4:192.0.2.0/24 -all")],
            ("_spf.example.com", "TXT"): [rr("_spf.example.com", "TXT", "v=spf1 a mx ip6:2001:db8::/32 ~all")],
        }))
        self.assertEqual((res.status, res.score, res.data["lookups"], res.data["all_qualifier"]), ("PASS", 25, 3, "-"))

    def test_spf_exceeds_ten_lookup_limit(self) -> None:
        includes = " ".join(f"include:s{i}.example.com" for i in range(11))
        records = {("example.com", "TXT"): [rr("example.com", "TXT", f"v=spf1 {includes} -all")]}
        for i in range(11):
            records[(f"s{i}.example.com", "TXT")] = [rr(f"s{i}.example.com", "TXT", "v=spf1 ip4:192.0.2.1 -all")]
        res = check_spf("example.com", MockResolver(records))
        self.assertEqual((res.status, res.data["lookups"]), ("FAIL", 11))
        self.assertLessEqual(res.score, 5)

    def test_spf_duplicate_records(self) -> None:
        res = check_spf("example.com", MockResolver({
            ("example.com", "TXT"): [rr("example.com", "TXT", "v=spf1 mx -all"), rr("example.com", "TXT", "v=spf1 ip4:192.0.2.1 -all")],
        }))
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(res.data["duplicate"])

    def test_spf_plus_all_and_question_all(self) -> None:
        self.assertEqual(check_spf("example.com", MockResolver({("example.com", "TXT"): [rr("example.com", "TXT", "v=spf1 +all")]})).status, "FAIL")
        self.assertEqual(check_spf("example.com", MockResolver({("example.com", "TXT"): [rr("example.com", "TXT", "v=spf1 mx ?all")]})).status, "WARN")

    def test_spf_redirect_and_loop_detection(self) -> None:
        resolver = MockResolver({
            ("example.com", "TXT"): [rr("example.com", "TXT", "v=spf1 redirect=other.example.com")],
            ("other.example.com", "TXT"): [rr("other.example.com", "TXT", "v=spf1 include:example.com -all")],
        })
        lookups, _, _, has_loop = count_spf_lookups("example.com", "v=spf1 redirect=other.example.com", resolver)
        self.assertEqual((lookups, has_loop), (2, True))
        self.assertEqual(check_spf("example.com", resolver).status, "FAIL")


class TestDMARCCheck(unittest.TestCase):
    def test_reject_with_rua(self) -> None:
        rec = "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc@example.com; ruf=mailto:forensic@example.com"
        res = check_dmarc("example.com", MockResolver({("_dmarc.example.com", "TXT"): [rr("_dmarc.example.com", "TXT", rec)]}))
        self.assertEqual((res.status, res.score), ("PASS", 25))
        self.assertEqual((res.data["policy"], res.data["subdomain_policy"], res.data["adkim"], res.data["aspf"]), ("reject", "reject", "s", "s"))

    def test_none_policy_warns(self) -> None:
        res = check_dmarc("example.com", MockResolver({("_dmarc.example.com", "TXT"): [rr("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:dmarc@example.com")]}))
        self.assertEqual((res.status, res.score), ("WARN", 15))

    def test_missing_dmarc_fails(self) -> None:
        res = check_dmarc("example.com", MockResolver({}))
        self.assertEqual((res.status, res.score), ("FAIL", 0))

    def test_partial_pct_warns(self) -> None:
        res = check_dmarc("example.com", MockResolver({("_dmarc.example.com", "TXT"): [rr("_dmarc.example.com", "TXT", "v=DMARC1; p=reject; pct=50; rua=mailto:dmarc@example.com")]}))
        self.assertEqual((res.status, res.data["pct"]), ("WARN", 50))


class TestDKIMCheck(unittest.TestCase):
    def test_rsa_key_bit_estimation(self) -> None:
        for bits in (2048, 1024, 512):
            self.assertEqual(estimate_dkim_key_bits("rsa", make_fake_rsa_spki_b64(bits)), bits)
        self.assertEqual(estimate_dkim_key_bits("ed25519", base64.b64encode(b"\x11" * 32).decode("ascii")), 256)

    def test_dkim_2048_pass(self) -> None:
        res = check_dkim("example.com", MockResolver({
            ("google._domainkey.example.com", "TXT"): [rr("google._domainkey.example.com", "TXT", f"v=DKIM1; k=rsa; p={make_fake_rsa_spki_b64(2048)}")],
        }))
        self.assertEqual((res.status, res.score, res.data["found"][0]["bits"]), ("PASS", 25, 2048))

    def test_dkim_1024_warns_and_revoked_fails(self) -> None:
        res_1024 = check_dkim("example.com", MockResolver({
            ("s1._domainkey.example.com", "TXT"): [rr("s1._domainkey.example.com", "TXT", f"v=DKIM1; k=rsa; p={make_fake_rsa_spki_b64(1024)}")],
        }), selectors=["s1"])
        self.assertEqual((res_1024.status, res_1024.score), ("WARN", 18))

        res_rev = check_dkim("example.com", MockResolver({
            ("old._domainkey.example.com", "TXT"): [rr("old._domainkey.example.com", "TXT", "v=DKIM1; p=")],
        }), selectors=["old"])
        self.assertEqual(res_rev.status, "FAIL")

    def test_dkim_missing_explicit_vs_autoprobe(self) -> None:
        empty = MockResolver({})
        self.assertEqual(check_dkim("example.com", empty, selectors=["custom"]).status, "FAIL")
        self.assertEqual(check_dkim("example.com", empty).status, "WARN")


class TestMTASTSCheck(unittest.TestCase):
    def test_valid_mta_sts_passes(self) -> None:
        res = check_mta_sts("example.com", MockResolver({
            ("_mta-sts.example.com", "TXT"): [rr("_mta-sts.example.com", "TXT", "v=STSv1; id=20250101T000000")],
        }))
        self.assertEqual((res.status, res.score, res.max_score), ("PASS", 0, 0))
        self.assertTrue(res.data["configured"])
        self.assertEqual(res.data["id"], "20250101T000000")

    def test_missing_mta_sts_is_info(self) -> None:
        res = check_mta_sts("example.com", MockResolver({}))
        self.assertEqual((res.status, res.score, res.max_score), ("INFO", 0, 0))
        self.assertFalse(res.data["configured"])

    def test_invalid_or_duplicate_mta_sts_warns(self) -> None:
        res_bad = check_mta_sts("example.com", MockResolver({
            ("_mta-sts.example.com", "TXT"): [rr("_mta-sts.example.com", "TXT", "v=STSv1; id=bad-id!")],
        }))
        self.assertEqual(res_bad.status, "WARN")

        res_dup = check_mta_sts("example.com", MockResolver({
            ("_mta-sts.example.com", "TXT"): [
                rr("_mta-sts.example.com", "TXT", "v=STSv1; id=20250101"),
                rr("_mta-sts.example.com", "TXT", "v=STSv1; id=20250102"),
            ],
        }))
        self.assertEqual(res_dup.status, "WARN")
        self.assertTrue(res_dup.data["duplicate"])


class TestTLSRPTCheck(unittest.TestCase):
    def test_valid_tls_rpt_passes(self) -> None:
        rec = "v=TLSRPTv1; rua=mailto:tlsrpt@example.com,https://rpt.example.com/v1"
        res = check_tls_rpt("example.com", MockResolver({
            ("_smtp._tls.example.com", "TXT"): [rr("_smtp._tls.example.com", "TXT", rec)],
        }))
        self.assertEqual((res.status, res.score, res.max_score), ("PASS", 0, 0))
        self.assertEqual(res.data["rua"], ["mailto:tlsrpt@example.com", "https://rpt.example.com/v1"])

    def test_missing_tls_rpt_is_info(self) -> None:
        res = check_tls_rpt("example.com", MockResolver({}))
        self.assertEqual((res.status, res.score, res.max_score), ("INFO", 0, 0))
        self.assertFalse(res.data["configured"])

    def test_missing_rua_or_duplicate_tls_rpt_warns(self) -> None:
        res_bad = check_tls_rpt("example.com", MockResolver({
            ("_smtp._tls.example.com", "TXT"): [rr("_smtp._tls.example.com", "TXT", "v=TLSRPTv1; rua=ftp://invalid")],
        }))
        self.assertEqual(res_bad.status, "WARN")

        res_dup = check_tls_rpt("example.com", MockResolver({
            ("_smtp._tls.example.com", "TXT"): [
                rr("_smtp._tls.example.com", "TXT", "v=TLSRPTv1; rua=mailto:a@example.com"),
                rr("_smtp._tls.example.com", "TXT", "v=TLSRPTv1; rua=mailto:b@example.com"),
            ],
        }))
        self.assertEqual(res_dup.status, "WARN")
        self.assertTrue(res_dup.data["duplicate"])


class TestPTRAndAudit(unittest.TestCase):
    def test_ptr_fcrdns_pass_and_mismatch(self) -> None:
        res_ok = check_ptr("192.0.2.10", MockResolver({
            ("10.2.0.192.in-addr.arpa", "PTR"): [rr("10.2.0.192.in-addr.arpa", "PTR", "mail.example.com")],
            ("mail.example.com", "A"): [rr("mail.example.com", "A", "192.0.2.10")],
        }))
        self.assertEqual((res_ok.status, res_ok.data["fcrdns"]), ("PASS", True))

        res_bad = check_ptr("192.0.2.10", MockResolver({
            ("10.2.0.192.in-addr.arpa", "PTR"): [rr("10.2.0.192.in-addr.arpa", "PTR", "mail.example.com")],
            ("mail.example.com", "A"): [rr("mail.example.com", "A", "192.0.2.99")],
        }))
        self.assertEqual((res_bad.status, res_bad.data["fcrdns"]), ("WARN", False))

    def test_full_audit_perfect_score(self) -> None:
        report = run_audit("example.com", healthy_resolver(), ip="192.0.2.10")
        self.assertEqual((report.score, report.grade, len(report.checks)), (100, "A", 7))


if __name__ == "__main__":
    unittest.main()
