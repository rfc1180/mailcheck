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


def _build_mock_response(
    txid: int,
    qname: str,
    qtype: int,
    answers: list[tuple[bytes, int, int, bytes]],
    *,
    rcode: int = RCODE_NOERROR,
    truncated: bool = False,
) -> bytes:
    """Build a valid RFC 1035 response packet for testing."""
    flags = 0x8180 | (rcode & 0x0F)
    if truncated:
        flags |= 0x0200
    header = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    question = encode_name(qname) + struct.pack("!HH", qtype, CLASS_IN)
    body = bytearray(header + question)
    for rr_name_wire, rtype, ttl, rdata in answers:
        body.extend(rr_name_wire)
        body.extend(struct.pack("!HHIH", rtype, CLASS_IN, ttl, len(rdata)))
        body.extend(rdata)
    return bytes(body)


class TestDNSWireFormat(unittest.TestCase):
    def test_encode_name_standard(self) -> None:
        self.assertEqual(
            encode_name("mail.example.com"),
            b"\x04mail\x07example\x03com\x00",
        )
        self.assertEqual(
            encode_name("example.com."),
            b"\x07example\x03com\x00",
        )

    def test_encode_name_root(self) -> None:
        self.assertEqual(encode_name("."), b"\x00")
        self.assertEqual(encode_name(""), b"\x00")

    def test_encode_name_invalid_label(self) -> None:
        with self.assertRaises(DNSError):
            encode_name("a" * 64 + ".example.com")
        with self.assertRaises(DNSError):
            encode_name("bad..example.com")

    def test_decode_name_with_compression_pointer(self) -> None:
        # Offset 0: example.com\0 (13 bytes)
        # Offset 13: \x04mail + pointer to offset 0 (0xC0 0x00)
        buf = b"\x07example\x03com\x00\x04mail\xc0\x00"
        name, next_off = decode_name(buf, 13)
        self.assertEqual(name, "mail.example.com")
        self.assertEqual(next_off, 20)

    def test_decode_name_pointer_loop_raises(self) -> None:
        # Pointer at offset 0 pointing back to offset 0
        buf = b"\xc0\x00"
        with self.assertRaises(DNSError):
            decode_name(buf, 0)

    def test_build_query_with_and_without_edns(self) -> None:
        txid, pkt_edns = build_query("example.com", TYPE_TXT, txid=0x1234, edns=True)
        self.assertEqual(txid, 0x1234)
        _, _, qd, _, _, ar = struct.unpack("!HHHHHH", pkt_edns[:12])
        self.assertEqual(qd, 1)
        self.assertEqual(ar, 1)

        _, pkt_plain = build_query("example.com", TYPE_A, txid=0x5678, edns=False)
        _, _, qd2, _, _, ar2 = struct.unpack("!HHHHHH", pkt_plain[:12])
        self.assertEqual(qd2, 1)
        self.assertEqual(ar2, 0)

    def test_parse_a_and_aaaa_records(self) -> None:
        a_rdata = socket.inet_pton(socket.AF_INET, "192.0.2.10")
        aaaa_rdata = socket.inet_pton(socket.AF_INET6, "2001:db8::10")
        # Compression pointer 0xC00C points to QNAME at offset 12
        pkt = _build_mock_response(
            0x0042,
            "mail.example.com",
            TYPE_A,
            [
                (b"\xc0\x0c", TYPE_A, 300, a_rdata),
                (b"\xc0\x0c", TYPE_AAAA, 300, aaaa_rdata),
            ],
        )
        resp = parse_response(pkt, expected_txid=0x0042)
        self.assertEqual(resp.rcode, RCODE_NOERROR)
        self.assertFalse(resp.truncated)
        self.assertEqual(len(resp.answers), 2)
        self.assertEqual(resp.answers[0].rtype, "A")
        self.assertEqual(resp.answers[0].value, "192.0.2.10")
        self.assertEqual(resp.answers[1].rtype, "AAAA")
        self.assertEqual(resp.answers[1].value, "2001:db8::10")

    def test_parse_mx_and_null_mx(self) -> None:
        mx1 = struct.pack("!H", 10) + encode_name("mx1.example.com")
        null_mx = struct.pack("!H", 0) + b"\x00"
        pkt = _build_mock_response(
            0x0099,
            "example.com",
            TYPE_MX,
            [
                (b"\xc0\x0c", TYPE_MX, 600, mx1),
                (b"\xc0\x0c", TYPE_MX, 600, null_mx),
            ],
        )
        resp = parse_response(pkt, expected_txid=0x0099)
        self.assertEqual(resp.answers[0].priority, 10)
        self.assertEqual(resp.answers[0].value, "mx1.example.com")
        self.assertEqual(resp.answers[1].priority, 0)
        self.assertEqual(resp.answers[1].value, ".")

    def test_parse_multichunk_txt(self) -> None:
        chunk1 = b"v=spf1 include:_spf.example.com "
        chunk2 = b"ip4:192.0.2.0/24 -all"
        rdata = bytes([len(chunk1)]) + chunk1 + bytes([len(chunk2)]) + chunk2
        pkt = _build_mock_response(
            0x0101,
            "example.com",
            TYPE_TXT,
            [(b"\xc0\x0c", TYPE_TXT, 300, rdata)],
        )
        resp = parse_response(pkt, expected_txid=0x0101)
        self.assertEqual(
            resp.answers[0].value,
            "v=spf1 include:_spf.example.com ip4:192.0.2.0/24 -all",
        )

    def test_parse_ptr_and_cname(self) -> None:
        ptr_rdata = encode_name("mail.example.com")
        cname_rdata = encode_name("target.example.com")
        pkt = _build_mock_response(
            0x0202,
            "10.2.0.192.in-addr.arpa",
            TYPE_PTR,
            [
                (b"\xc0\x0c", TYPE_PTR, 300, ptr_rdata),
                (b"\xc0\x0c", TYPE_CNAME, 300, cname_rdata),
            ],
        )
        resp = parse_response(pkt, expected_txid=0x0202)
        self.assertEqual(resp.answers[0].rtype, "PTR")
        self.assertEqual(resp.answers[0].value, "mail.example.com")
        self.assertEqual(resp.answers[1].rtype, "CNAME")
        self.assertEqual(resp.answers[1].value, "target.example.com")

    def test_parse_response_txid_mismatch_and_short_header(self) -> None:
        pkt = _build_mock_response(0x1111, "example.com", TYPE_A, [])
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
            servers = get_system_nameservers(path)
            self.assertEqual(servers, ["192.0.2.53", "2001:db8::53"])
        finally:
            os.unlink(path)

        # Missing file falls back to defaults
        self.assertEqual(get_system_nameservers("/nonexistent/resolv.conf"), ["1.1.1.1", "8.8.8.8"])

    def test_resolver_tcp_fallback_on_truncation(self) -> None:
        resolver = Resolver(nameservers=["192.0.2.53"], timeout=1.0)
        txt = b"v=spf1 -all"
        txt_rdata = bytes([len(txt)]) + txt

        def fake_udp(_server: str, packet: bytes) -> bytes:
            txid = struct.unpack("!H", packet[:2])[0]
            return _build_mock_response(txid, "example.com", TYPE_TXT, [], truncated=True)

        def fake_tcp(_server: str, packet: bytes) -> bytes:
            txid = struct.unpack("!H", packet[:2])[0]
            return _build_mock_response(
                txid,
                "example.com",
                TYPE_TXT,
                [(b"\xc0\x0c", TYPE_TXT, 300, txt_rdata)],
                truncated=False,
            )

        with patch.object(resolver, "_query_udp", side_effect=fake_udp) as m_udp, patch.object(
            resolver, "_query_tcp", side_effect=fake_tcp
        ) as m_tcp:
            records = resolver.query("example.com", "TXT")
            self.assertEqual(m_udp.call_count, 1)
            self.assertEqual(m_tcp.call_count, 1)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].value, "v=spf1 -all")

    def test_resolver_nxdomain_returns_empty(self) -> None:
        resolver = Resolver(nameservers=["192.0.2.53"], timeout=1.0)

        def fake_udp(_server: str, packet: bytes) -> bytes:
            txid = struct.unpack("!H", packet[:2])[0]
            return _build_mock_response(
                txid, "missing.example.com", TYPE_A, [], rcode=RCODE_NXDOMAIN
            )

        with patch.object(resolver, "_query_udp", side_effect=fake_udp):
            self.assertEqual(resolver.query("missing.example.com", "A"), [])


if __name__ == "__main__":
    unittest.main()
