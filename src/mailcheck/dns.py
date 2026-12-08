"""Pure-Python RFC 1035 DNS-over-UDP/TCP client with zero external dependencies."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
import random
import socket
import struct
from typing import Iterable

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_PTR = 12
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_OPT = 41

CLASS_IN = 1

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5

NAME_TO_TYPE: dict[str, int] = {
    "A": TYPE_A,
    "NS": TYPE_NS,
    "CNAME": TYPE_CNAME,
    "PTR": TYPE_PTR,
    "MX": TYPE_MX,
    "TXT": TYPE_TXT,
    "AAAA": TYPE_AAAA,
}

TYPE_TO_NAME: dict[int, str] = {v: k for k, v in NAME_TO_TYPE.items()}

DEFAULT_NAMESERVERS = ("1.1.1.1", "8.8.8.8")


class DNSError(Exception):
    """Raised when a DNS query fails due to network or protocol errors."""


@dataclass(frozen=True)
class DNSRecord:
    """Represents a single parsed DNS resource record."""

    name: str
    rtype: str
    ttl: int
    value: str
    priority: int | None = None


@dataclass(frozen=True)
class DNSResponse:
    """Represents a parsed DNS response message."""

    txid: int
    rcode: int
    truncated: bool
    answers: list[DNSRecord]


def encode_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 wire format."""
    cleaned = name.strip().rstrip(".")
    if not cleaned:
        return b"\x00"

    parts = cleaned.split(".")
    encoded = bytearray()
    for label in parts:
        try:
            raw = label.encode("idna")
        except UnicodeError as exc:
            raise DNSError(f"Invalid DNS label in {name!r}: {exc}") from exc
        if not raw or len(raw) > 63:
            raise DNSError(f"Invalid DNS label length in {name!r}")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    if len(encoded) > 255:
        raise DNSError(f"DNS name exceeds 255 octets: {name!r}")
    return bytes(encoded)


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name, supporting message compression pointers."""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    visited: set[int] = set()
    length = len(data)

    while True:
        if offset >= length:
            raise DNSError("Truncated DNS name")
        if offset in visited:
            raise DNSError("Compression pointer loop in DNS response")
        visited.add(offset)

        octet = data[offset]
        if octet == 0:
            if not jumped:
                next_offset = offset + 1
            break

        if (octet & 0xC0) == 0xC0:
            if offset + 1 >= length:
                raise DNSError("Truncated DNS compression pointer")
            pointer = ((octet & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
                jumped = True
            offset = pointer
            continue

        if octet & 0xC0:
            raise DNSError(f"Unsupported DNS label type: 0x{octet:02x}")

        end = offset + 1 + octet
        if end > length:
            raise DNSError("Truncated DNS label")
        labels.append(data[offset + 1 : end].decode("ascii", errors="replace"))
        offset = end

    return ".".join(labels), next_offset


def build_query(
    name: str,
    qtype: int,
    *,
    txid: int | None = None,
    edns: bool = True,
) -> tuple[int, bytes]:
    """Build an RFC 1035 DNS query packet (optionally with EDNS0 4096-byte UDP)."""
    qid = random.randint(0, 0xFFFF) if txid is None else (txid & 0xFFFF)
    flags = 0x0100  # Standard query, Recursion Desired (RD=1)
    arcount = 1 if edns else 0
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, arcount)
    question = encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)
    if edns:
        # EDNS0 OPT pseudo-RR: root name, TYPE=41, UDP payload=4096, TTL=0, RDLEN=0
        opt = b"\x00" + struct.pack("!HHIH", TYPE_OPT, 4096, 0, 0)
        return qid, header + question + opt
    return qid, header + question


def _parse_txt_rdata(data: bytes, offset: int, rdlength: int) -> str:
    """Parse one or more length-prefixed character strings in a TXT RDATA."""
    end = offset + rdlength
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

    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(
        "!HHHHHH", data[:12]
    )
    if expected_txid is not None and txid != expected_txid:
        raise DNSError(f"Transaction ID mismatch: expected {expected_txid}, got {txid}")

    rcode = flags & 0x000F
    truncated = bool(flags & 0x0200)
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
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(data):
            raise DNSError("Truncated DNS resource record RDATA")

        rdata_start = offset
        offset += rdlength
        type_name = TYPE_TO_NAME.get(rtype, str(rtype))

        if rtype == TYPE_A and rdlength == 4:
            value = socket.inet_ntop(socket.AF_INET, data[rdata_start : rdata_start + 4])
            answers.append(DNSRecord(name=rr_name, rtype="A", ttl=ttl, value=value))
        elif rtype == TYPE_AAAA and rdlength == 16:
            value = socket.inet_ntop(
                socket.AF_INET6, data[rdata_start : rdata_start + 16]
            )
            answers.append(DNSRecord(name=rr_name, rtype="AAAA", ttl=ttl, value=value))
        elif rtype == TYPE_MX and rdlength >= 3:
            priority = struct.unpack("!H", data[rdata_start : rdata_start + 2])[0]
            exchange, _ = decode_name(data, rdata_start + 2)
            answers.append(
                DNSRecord(
                    name=rr_name,
                    rtype="MX",
                    ttl=ttl,
                    value=exchange or ".",
                    priority=priority,
                )
            )
        elif rtype == TYPE_TXT:
            text = _parse_txt_rdata(data, rdata_start, rdlength)
            answers.append(DNSRecord(name=rr_name, rtype="TXT", ttl=ttl, value=text))
        elif rtype in (TYPE_CNAME, TYPE_PTR, TYPE_NS):
            target, _ = decode_name(data, rdata_start)
            answers.append(
                DNSRecord(name=rr_name, rtype=type_name, ttl=ttl, value=target)
            )

    return DNSResponse(txid=txid, rcode=rcode, truncated=truncated, answers=answers)


def get_system_nameservers(resolv_conf: str = "/etc/resolv.conf") -> list[str]:
    """Read nameserver IPs from /etc/resolv.conf, falling back to public resolvers."""
    servers: list[str] = []
    if os.path.isfile(resolv_conf):
        try:
            with open(resolv_conf, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", ";")):
                        continue
                    parts = stripped.split()
                    if len(parts) >= 2 and parts[0].lower() == "nameserver":
                        candidate = parts[1].split("%", 1)[0]
                        try:
                            ipaddress.ip_address(candidate)
                        except ValueError:
                            continue
                        if candidate not in servers:
                            servers.append(candidate)
        except OSError:
            pass
    return servers or list(DEFAULT_NAMESERVERS)


def reverse_ip_name(ip: str) -> str:
    """Return the reverse-DNS PTR domain for an IPv4 or IPv6 address."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise DNSError(f"Invalid IP address: {ip!r}") from exc
    return addr.reverse_pointer


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly `size` bytes from a TCP socket."""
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
        self,
        nameservers: Iterable[str] | None = None,
        timeout: float = 3.0,
        port: int = 53,
    ) -> None:
        self.nameservers = (
            list(nameservers) if nameservers is not None else get_system_nameservers()
        )
        if not self.nameservers:
            self.nameservers = list(DEFAULT_NAMESERVERS)
        self.timeout = timeout
        self.port = port

    def _query_udp(self, server: str, packet: bytes) -> bytes:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(packet, (server, self.port))
            data, _ = sock.recvfrom(65535)
            return data

    def _query_tcp(self, server: str, packet: bytes) -> bytes:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        framed = struct.pack("!H", len(packet)) + packet
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect((server, self.port))
            sock.sendall(framed)
            length_bytes = _recv_exact(sock, 2)
            resp_len = struct.unpack("!H", length_bytes)[0]
            return _recv_exact(sock, resp_len)

    def _send(self, name: str, qtype: int) -> DNSResponse:
        txid, packet = build_query(name, qtype)
        last_error: Exception | None = None

        for server in self.nameservers:
            try:
                raw = self._query_udp(server, packet)
                resp = parse_response(raw, expected_txid=txid)
                if resp.truncated:
                    raw_tcp = self._query_tcp(server, packet)
                    resp = parse_response(raw_tcp, expected_txid=txid)
                if resp.rcode in (RCODE_NOERROR, RCODE_NXDOMAIN):
                    return resp
                last_error = DNSError(
                    f"Nameserver {server} returned DNS RCODE {resp.rcode}"
                )
            except (OSError, DNSError) as exc:
                last_error = exc

        raise DNSError(
            f"DNS query failed for {name} ({TYPE_TO_NAME.get(qtype, qtype)}): {last_error}"
        )

    def query(self, name: str, rtype: str) -> list[DNSRecord]:
        """Query DNS records of `rtype` for `name`."""
        upper = rtype.upper()
        if upper not in NAME_TO_TYPE:
            raise DNSError(f"Unsupported record type: {rtype!r}")
        qtype = NAME_TO_TYPE[upper]
        resp = self._send(name, qtype)
        if resp.rcode == RCODE_NXDOMAIN:
            return []
        return [rec for rec in resp.answers if rec.rtype == upper]
