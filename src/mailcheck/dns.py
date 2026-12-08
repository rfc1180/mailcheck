"""Pure-Python RFC 1035 DNS-over-UDP/TCP client with zero external dependencies."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
import random
import socket
import struct
from typing import Iterable

TYPE_A, TYPE_NS, TYPE_CNAME, TYPE_PTR, TYPE_MX, TYPE_TXT, TYPE_AAAA, TYPE_OPT = (
    1, 2, 5, 12, 15, 16, 28, 41
)
CLASS_IN = 1
RCODE_NOERROR, RCODE_NXDOMAIN = 0, 3

NAME_TO_TYPE: dict[str, int] = {
    "A": TYPE_A, "NS": TYPE_NS, "CNAME": TYPE_CNAME,
    "PTR": TYPE_PTR, "MX": TYPE_MX, "TXT": TYPE_TXT, "AAAA": TYPE_AAAA,
}
TYPE_TO_NAME: dict[int, str] = {v: k for k, v in NAME_TO_TYPE.items()}
DEFAULT_NAMESERVERS = ("1.1.1.1", "8.8.8.8")


class DNSError(Exception):
    """Raised on DNS network or protocol errors."""


@dataclass(frozen=True)
class DNSRecord:
    name: str
    rtype: str
    ttl: int
    value: str
    priority: int | None = None


@dataclass(frozen=True)
class DNSResponse:
    txid: int
    rcode: int
    truncated: bool
    answers: list[DNSRecord]


def encode_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 wire format."""
    cleaned = name.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    out = bytearray()
    for label in cleaned.split("."):
        try:
            raw = label.encode("idna")
        except UnicodeError as exc:
            raise DNSError(f"Invalid DNS label in {name!r}: {exc}") from exc
        if not raw or len(raw) > 63:
            raise DNSError(f"Invalid DNS label length in {name!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    if len(out) > 255:
        raise DNSError(f"DNS name exceeds 255 octets: {name!r}")
    return bytes(out)


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name with compression-pointer support."""
    labels: list[str] = []
    jumped, next_off, visited, total = False, offset, set(), len(data)
    while True:
        if offset >= total:
            raise DNSError("Truncated DNS name")
        if offset in visited:
            raise DNSError("Compression pointer loop in DNS response")
        visited.add(offset)
        octet = data[offset]
        if octet == 0:
            if not jumped:
                next_off = offset + 1
            break
        if (octet & 0xC0) == 0xC0:
            if offset + 1 >= total:
                raise DNSError("Truncated DNS compression pointer")
            if not jumped:
                next_off, jumped = offset + 2, True
            offset = ((octet & 0x3F) << 8) | data[offset + 1]
            continue
        if octet & 0xC0:
            raise DNSError(f"Unsupported DNS label type: 0x{octet:02x}")
        end = offset + 1 + octet
        if end > total:
            raise DNSError("Truncated DNS label")
        labels.append(data[offset + 1 : end].decode("ascii", errors="replace"))
        offset = end
    return ".".join(labels), next_off


def build_query(
    name: str, qtype: int, *, txid: int | None = None, edns: bool = True
) -> tuple[int, bytes]:
    """Build an RFC 1035 DNS query packet (optionally with EDNS0 4096-byte UDP)."""
    qid = random.randint(0, 0xFFFF) if txid is None else (txid & 0xFFFF)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1 if edns else 0)
    question = encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)
    opt = b"\x00" + struct.pack("!HHIH", TYPE_OPT, 4096, 0, 0) if edns else b""
    return qid, header + question + opt


def _parse_txt(data: bytes, offset: int, rdlen: int) -> str:
    end = offset + rdlen
    if end > len(data):
        raise DNSError("Truncated TXT RDATA")
    chunks: list[str] = []
    pos = offset
    while pos < end:
        slen = data[pos]
        pos += 1
        if pos + slen > end:
            raise DNSError("Truncated TXT character-string")
        chunks.append(data[pos : pos + slen].decode("utf-8", errors="replace"))
        pos += slen
    return "".join(chunks)


def parse_response(data: bytes, *, expected_txid: int | None = None) -> DNSResponse:
    """Parse an RFC 1035 DNS response packet."""
    if len(data) < 12:
        raise DNSError("DNS response shorter than 12-byte header")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if expected_txid is not None and txid != expected_txid:
        raise DNSError(f"Transaction ID mismatch: expected {expected_txid}, got {txid}")

    offset = 12
    for _ in range(qdcount):
        _, offset = decode_name(data, offset)
        if offset + 4 > len(data):
            raise DNSError("Truncated DNS question section")
        offset += 4

    answers: list[DNSRecord] = []
    for _ in range(ancount):
        rr_name, offset = decode_name(data, offset)
        if offset + 10 > len(data):
            raise DNSError("Truncated DNS resource record header")
        rtype, _, ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        rdata_start = offset + 10
        offset = rdata_start + rdlen
        if offset > len(data):
            raise DNSError("Truncated DNS resource record RDATA")

        if rtype == TYPE_A and rdlen == 4:
            val = socket.inet_ntop(socket.AF_INET, data[rdata_start:offset])
            answers.append(DNSRecord(rr_name, "A", ttl, val))
        elif rtype == TYPE_AAAA and rdlen == 16:
            val = socket.inet_ntop(socket.AF_INET6, data[rdata_start:offset])
            answers.append(DNSRecord(rr_name, "AAAA", ttl, val))
        elif rtype == TYPE_MX and rdlen >= 3:
            prio = struct.unpack("!H", data[rdata_start : rdata_start + 2])[0]
            exchange, _ = decode_name(data, rdata_start + 2)
            answers.append(DNSRecord(rr_name, "MX", ttl, exchange or ".", prio))
        elif rtype == TYPE_TXT:
            answers.append(DNSRecord(rr_name, "TXT", ttl, _parse_txt(data, rdata_start, rdlen)))
        elif rtype in (TYPE_CNAME, TYPE_PTR, TYPE_NS):
            target, _ = decode_name(data, rdata_start)
            answers.append(DNSRecord(rr_name, TYPE_TO_NAME[rtype], ttl, target))

    return DNSResponse(txid, flags & 0x0F, bool(flags & 0x0200), answers)


def get_system_nameservers(resolv_conf: str = "/etc/resolv.conf") -> list[str]:
    """Read nameserver IPs from /etc/resolv.conf, falling back to public resolvers."""
    servers: list[str] = []
    if os.path.isfile(resolv_conf):
        try:
            with open(resolv_conf, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.strip().split()
                    if len(parts) >= 2 and parts[0].lower() == "nameserver":
                        ip = parts[1].split("%", 1)[0]
                        try:
                            ipaddress.ip_address(ip)
                        except ValueError:
                            continue
                        if ip not in servers:
                            servers.append(ip)
        except OSError:
            pass
    return servers or list(DEFAULT_NAMESERVERS)


def reverse_ip_name(ip: str) -> str:
    """Return the reverse-DNS PTR domain for an IPv4 or IPv6 address."""
    try:
        return ipaddress.ip_address(ip.strip()).reverse_pointer
    except ValueError as exc:
        raise DNSError(f"Invalid IP address: {ip!r}") from exc


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise DNSError("TCP connection closed prematurely")
        buf.extend(chunk)
    return bytes(buf)


class Resolver:
    """Pure-Python DNS stub resolver using UDP with automatic TCP fallback."""

    def __init__(
        self, nameservers: Iterable[str] | None = None, timeout: float = 3.0, port: int = 53
    ) -> None:
        self.nameservers = (list(nameservers) if nameservers is not None else get_system_nameservers()) or list(DEFAULT_NAMESERVERS)
        self.timeout = timeout
        self.port = port

    def _query_udp(self, server: str, packet: bytes) -> bytes:
        fam = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(fam, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(packet, (server, self.port))
            return sock.recvfrom(65535)[0]

    def _query_tcp(self, server: str, packet: bytes) -> bytes:
        fam = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(fam, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect((server, self.port))
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            resp_len = struct.unpack("!H", _recv_exact(sock, 2))[0]
            return _recv_exact(sock, resp_len)

    def _send(self, name: str, qtype: int) -> DNSResponse:
        txid, packet = build_query(name, qtype)
        last_error: Exception | None = None
        for server in self.nameservers:
            try:
                resp = parse_response(self._query_udp(server, packet), expected_txid=txid)
                if resp.truncated:
                    resp = parse_response(self._query_tcp(server, packet), expected_txid=txid)
                if resp.rcode in (RCODE_NOERROR, RCODE_NXDOMAIN):
                    return resp
                last_error = DNSError(f"Nameserver {server} returned DNS RCODE {resp.rcode}")
            except (OSError, DNSError) as exc:
                last_error = exc
        raise DNSError(f"DNS query failed for {name} ({TYPE_TO_NAME.get(qtype, qtype)}): {last_error}")

    def query(self, name: str, rtype: str) -> list[DNSRecord]:
        """Query DNS records of `rtype` for `name`."""
        upper = rtype.upper()
        if upper not in NAME_TO_TYPE:
            raise DNSError(f"Unsupported record type: {rtype!r}")
        resp = self._send(name, NAME_TO_TYPE[upper])
        if resp.rcode == RCODE_NXDOMAIN:
            return []
        return [rec for rec in resp.answers if rec.rtype == upper]
