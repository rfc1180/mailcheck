"""Unit tests for the pure-Python RFC 1035 DNS client."""

from __future__ import annotations

import os
import socket
import struct
import tempfile
import unittest
from unittest.mock import patch

from mailcheck.dns import (
    CLASS_IN,
    DNSError,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    Resolver,
    TYPE_A,
    TYPE_AAAA,
    TYPE_CNAME,
    TYPE_MX,
    TYPE_PTR,
    TYPE_TXT,
    build_query,
    decode_name,
    encode_name,
    get_system_nameservers,
    parse_response,
    reverse_ip_name,
)


def _mock_response(
    txid: int, qname: str, qtype: int, answers: list[tuple[bytes, int, int, bytes]],
    *, rcode: int = RCODE_NOERROR, truncated: bool = False,
) -> bytes:
    flags = 0x8180 | (rcode & 0x0F) | (0x0200 if truncated else 0)
    body = bytearray(struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0))
    body.extend(encode_name(qname) + struct.pack("!HH", qtype, CLASS_IN))
    for rr_name, rtype, ttl, rdata in answers:
        body.extend(rr_name + struct.pack("!HHIH", rtype, CLASS_IN, ttl, len(rdata)) + rdata)
    return bytes(body)


class TestDNSWireFormat(unittest.TestCase):
    def test_encode_name_standard(self) -> None:
        self.assertEqual(encode_name("mail.example.com"), b"\x04mail\x07example\x03com\x00")
        self.assertEqual(encode_name("example.com."), b"\x07example\x03com\x00")

    def test_encode_name_root(self) -> None:
        self.assertEqual(encode_name("."), b"\x00")
        self.assertEqual(encode_name(""), b"\x00")

    def test_encode_name_invalid_label(self) -> None:
        for bad in ("a" * 64 + ".example.com", "bad..example.com"):
            with self.assertRaises(DNSError):
                encode_name(bad)

    def test_decode_name_with_compression_pointer(self) -> None:
        buf = b"\x07example\x03com\x00\x04mail\xc0\x00"
        self.assertEqual(decode_name(buf, 13), ("mail.example.com", 20))

    def test_decode_name_pointer_loop_raises(self) -> None:
        with self.assertRaises(DNSError):
            decode_name(b"\xc0\x00", 0)

    def test_build_query_with_and_without_edns(self) -> None:
        txid, pkt_edns = build_query("example.com", TYPE_TXT, txid=0x1234, edns=True)
        self.assertEqual(txid, 0x1234)
        self.assertEqual(struct.unpack("!HHHHHH", pkt_edns[:12])[2::3], (1, 1))

        _, pkt_plain = build_query("example.com", TYPE_A, txid=0x5678, edns=False)
        self.assertEqual(struct.unpack("!HHHHHH", pkt_plain[:12])[2::3], (1, 0))

    def test_parse_a_and_aaaa_records(self) -> None:
        pkt = _mock_response(0x0042, "mail.example.com", TYPE_A, [
            (b"\xc0\x0c", TYPE_A, 300, socket.inet_pton(socket.AF_INET, "192.0.2.10")),
            (b"\xc0\x0c", TYPE_AAAA, 300, socket.inet_pton(socket.AF_INET6, "2001:db8::10")),
        ])
        resp = parse_response(pkt, expected_txid=0x0042)
        self.assertEqual((resp.rcode, resp.truncated), (RCODE_NOERROR, False))
        self.assertEqual([(a.rtype, a.value) for a in resp.answers], [("A", "192.0.2.10"), ("AAAA", "2001:db8::10")])

    def test_parse_mx_and_null_mx(self) -> None:
        pkt = _mock_response(0x0099, "example.com", TYPE_MX, [
            (b"\xc0\x0c", TYPE_MX, 600, struct.pack("!H", 10) + encode_name("mx1.example.com")),
            (b"\xc0\x0c", TYPE_MX, 600, struct.pack("!H", 0) + b"\x00"),
        ])
        resp = parse_response(pkt, expected_txid=0x0099)
        self.assertEqual([(a.priority, a.value) for a in resp.answers], [(10, "mx1.example.com"), (0, ".")])

    def test_parse_multichunk_txt(self) -> None:
        c1, c2 = b"v=spf1 include:_spf.example.com ", b"ip4:192.0.2.0/24 -all"
        pkt = _mock_response(0x0101, "example.com", TYPE_TXT, [(b"\xc0\x0c", TYPE_TXT, 300, bytes([len(c1)]) + c1 + bytes([len(c2)]) + c2)])
        self.assertEqual(parse_response(pkt, expected_txid=0x0101).answers[0].value, "v=spf1 include:_spf.example.com ip4:192.0.2.0/24 -all")

    def test_parse_ptr_and_cname(self) -> None:
        pkt = _mock_response(0x0202, "10.2.0.192.in-addr.arpa", TYPE_PTR, [
            (b"\xc0\x0c", TYPE_PTR, 300, encode_name("mail.example.com")),
            (b"\xc0\x0c", TYPE_CNAME, 300, encode_name("target.example.com")),
        ])
        resp = parse_response(pkt, expected_txid=0x0202)
        self.assertEqual([(a.rtype, a.value) for a in resp.answers], [("PTR", "mail.example.com"), ("CNAME", "target.example.com")])

    def test_parse_response_txid_mismatch_and_short_header(self) -> None:
        pkt = _mock_response(0x1111, "example.com", TYPE_A, [])
        with self.assertRaises(DNSError):
            parse_response(pkt, expected_txid=0x2222)
        with self.assertRaises(DNSError):
            parse_response(b"\x00\x01\x02")


class TestDNSResolverAndHelpers(unittest.TestCase):
    def test_reverse_ip_name(self) -> None:
        self.assertEqual(reverse_ip_name("192.0.2.10"), "10.2.0.192.in-addr.arpa")
        self.assertTrue(reverse_ip_name("2001:db8::1").endswith(".ip6.arpa"))
        with self.assertRaises(DNSError):
            reverse_ip_name("not-an-ip")

    def test_get_system_nameservers(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False) as tmp:
            tmp.write("# comment\nnameserver 192.0.2.53\nnameserver invalid\nnameserver 2001:db8::53\n")
            path = tmp.name
        try:
            self.assertEqual(get_system_nameservers(path), ["192.0.2.53", "2001:db8::53"])
        finally:
            os.unlink(path)
        self.assertEqual(get_system_nameservers("/nonexistent/resolv.conf"), ["1.1.1.1", "8.8.8.8"])

    def test_resolver_tcp_fallback_on_truncation(self) -> None:
        resolver = Resolver(nameservers=["192.0.2.53"], timeout=1.0)
        txt_rdata = b"\x0bv=spf1 -all"
        fake_udp = lambda _s, pkt: _mock_response(struct.unpack("!H", pkt[:2])[0], "example.com", TYPE_TXT, [], truncated=True)
        fake_tcp = lambda _s, pkt: _mock_response(struct.unpack("!H", pkt[:2])[0], "example.com", TYPE_TXT, [(b"\xc0\x0c", TYPE_TXT, 300, txt_rdata)])
        with patch.object(resolver, "_query_udp", side_effect=fake_udp) as m_udp, patch.object(resolver, "_query_tcp", side_effect=fake_tcp) as m_tcp:
            records = resolver.query("example.com", "TXT")
            self.assertEqual((m_udp.call_count, m_tcp.call_count, len(records), records[0].value), (1, 1, 1, "v=spf1 -all"))

    def test_resolver_nxdomain_returns_empty(self) -> None:
        resolver = Resolver(nameservers=["192.0.2.53"], timeout=1.0)
        fake_udp = lambda _s, pkt: _mock_response(struct.unpack("!H", pkt[:2])[0], "missing.example.com", TYPE_A, [], rcode=RCODE_NXDOMAIN)
        with patch.object(resolver, "_query_udp", side_effect=fake_udp):
            self.assertEqual(resolver.query("missing.example.com", "A"), [])


if __name__ == "__main__":
    unittest.main()
