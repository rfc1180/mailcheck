"""Email deliverability DNS audit checks (MX, SPF, DMARC, DKIM, PTR, MTA-STS, TLS-RPT) and scoring."""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field
import ipaddress
import re
from typing import Any, Protocol, Sequence

from mailcheck.dns import DNSError, DNSRecord, reverse_ip_name

COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim")
SPF_MAX_DNS_LOOKUPS = 10


class DNSClient(Protocol):
    def query(self, name: str, rtype: str) -> list[DNSRecord]: ...


@dataclass
class CheckResult:
    name: str
    status: str  # PASS, WARN, FAIL, INFO
    summary: str
    score: int
    max_score: int
    details: list[str] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditReport:
    domain: str
    score: int
    grade: str
    checks: list[CheckResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "score": self.score,
            "grade": self.grade,
            "checks": [asdict(c) for c in self.checks],
        }


def normalize_domain(raw: str) -> str:
    """Normalize a domain, URL, or email address to a clean hostname."""
    text = raw.strip().lower()
    if "@" in text and "://" not in text:
        text = text.rsplit("@", 1)[1]
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if not text or "." not in text or any(ch.isspace() for ch in text):
        raise ValueError(f"Invalid domain: {raw!r}")
    return text


def _safe_query(resolver: DNSClient, name: str, rtype: str) -> tuple[list[DNSRecord], str | None]:
    try:
        return resolver.query(name, rtype), None
    except DNSError as exc:
        return [], str(exc)


def _resolve_ips(resolver: DNSClient, host: str) -> list[str]:
    a_recs, _ = _safe_query(resolver, host, "A")
    aaaa_recs, _ = _safe_query(resolver, host, "AAAA")
    return [r.value for r in a_recs] + [r.value for r in aaaa_recs]


def parse_tag_list(record: str) -> dict[str, str]:
    """Parse semicolon-separated tag=value DNS records (DMARC / DKIM)."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            key, val = part.split("=", 1)
            tags[key.strip().lower()] = val.strip()
    return tags


# --- MX ---

def check_mx(domain: str, resolver: DNSClient) -> CheckResult:
    """Audit MX records, priority order, Null MX (RFC 7505), and host resolution."""
    max_score = 25
    records, err = _safe_query(resolver, domain, "MX")
    if err:
        return CheckResult(
            "MX", "FAIL", f"DNS lookup failed: {err}", 0, max_score,
            hints=["Verify the domain exists and the configured nameserver is reachable."],
            data={"error": err},
        )

    if not records:
        fallback_ips = _resolve_ips(resolver, domain)
        if fallback_ips:
            return CheckResult(
                "MX", "WARN", "No MX records; implicit A/AAAA fallback only", 10, max_score,
                details=[f"Implicit fallback hosts: {', '.join(fallback_ips)}"],
                hints=[f"Add explicit MX records for {domain} instead of relying on RFC 5321 A/AAAA fallback."],
                data={"records": [], "fallback_ips": fallback_ips},
            )
        return CheckResult(
            "MX", "FAIL", "No MX records found", 0, max_score,
            hints=[f"Publish at least one MX record for {domain} (or Null MX '0 .' if it does not receive mail)."],
            data={"records": []},
        )

    sorted_mx = sorted(
        records, key=lambda r: (r.priority if r.priority is not None else 65535, r.value.lower())
    )
    if len(sorted_mx) == 1 and sorted_mx[0].priority == 0 and sorted_mx[0].value in (".", ""):
        return CheckResult(
            "MX", "WARN", "Null MX (0 .) configured (RFC 7505: domain rejects inbound mail)", 15, max_score,
            details=["0 . (explicitly does not accept email)"],
            hints=["This is intentional for send-only or parked domains; otherwise replace with real MX hosts."],
            data={"null_mx": True, "records": [{"priority": 0, "host": ".", "ips": []}]},
        )

    details: list[str] = []
    mx_data: list[dict[str, Any]] = []
    unresolved: list[str] = []
    for rec in sorted_mx:
        host = rec.value.rstrip(".")
        prio = rec.priority if rec.priority is not None else 0
        ips = _resolve_ips(resolver, host)
        mx_data.append({"priority": prio, "host": host, "ips": ips})
        if ips:
            shown = ", ".join(ips[:3]) + (f" (+{len(ips) - 3} more)" if len(ips) > 3 else "")
            details.append(f"{prio:<4} {host} -> {shown}")
        else:
            unresolved.append(host)
            details.append(f"{prio:<4} {host} -> UNRESOLVED (no A/AAAA)")

    data = {"records": mx_data, "unresolved": unresolved}
    if len(unresolved) == len(sorted_mx):
        return CheckResult(
            "MX", "FAIL", f"{len(sorted_mx)} MX record(s) found, but none resolve to A/AAAA",
            5, max_score, details=details,
            hints=[f"Ensure MX target(s) ({', '.join(unresolved)}) have valid A or AAAA records."],
            data=data,
        )
    if unresolved:
        return CheckResult(
            "MX", "WARN", f"{len(sorted_mx)} MX record(s), {len(unresolved)} unresolved",
            15, max_score, details=details,
            hints=[f"Fix or remove unresolved MX host(s): {', '.join(unresolved)}."],
            data=data,
        )
    return CheckResult("MX", "PASS", f"{len(sorted_mx)} MX record(s), all resolved", max_score, max_score, details=details, data=data)


# --- SPF (RFC 7208) ---

def _extract_spf(txt_records: Sequence[DNSRecord]) -> list[str]:
    return [
        r.value.strip()
        for r in txt_records
        if r.value.strip().lower() == "v=spf1" or r.value.strip().lower().startswith("v=spf1 ")
    ]


def count_spf_lookups(
    domain: str, record: str, resolver: DNSClient, *, _visited: set[str] | None = None
) -> tuple[int, list[str], list[str], bool]:
    """Recursively count RFC 7208 DNS-querying SPF mechanisms and modifiers."""
    visited = set(_visited or ()) | {domain.lower()}
    lookups, trace, warnings, has_loop = 0, [], [], False

    def _follow(label: str, target: str, kind: str) -> None:
        nonlocal lookups, has_loop
        lookups += 1
        trace.append(f"{label} (+1)")
        if target in visited:
            has_loop = True
            warnings.append(f"SPF {kind} loop detected involving {target}")
            return
        sub_txt, err = _safe_query(resolver, target, "TXT")
        if err:
            warnings.append(f"Failed to resolve {label}: {err}")
            return
        sub_spfs = _extract_spf(sub_txt)
        if len(sub_spfs) == 1:
            sc, st, sw, sl = count_spf_lookups(target, sub_spfs[0], resolver, _visited=visited)
            lookups += sc
            trace.extend(f"  {line}" for line in st)
            warnings.extend(sw)
            has_loop = has_loop or sl
        else:
            desc = "Redirect target" if kind == "redirect" else "Included domain"
            reason = "has multiple SPF records" if len(sub_spfs) > 1 else "has no SPF record"
            warnings.append(f"{desc} {target} {reason}")

    for token in record.split()[1:]:
        lower = token.lower()
        if "=" in lower and lower[0] not in "+-~?":
            mod, val = lower.split("=", 1)
            if mod == "redirect":
                target = val.strip().rstrip(".")
                _follow(f"redirect={target}", target, "redirect")
            continue

        mech = lower[1:] if lower[0] in "+-~?" else lower
        if mech.startswith("include:"):
            target = mech.split(":", 1)[1].strip().rstrip(".")
            _follow(f"include:{target}", target, "include")
        elif mech in ("a", "mx", "ptr") or mech.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
            lookups += 1
            trace.append(f"{token} (+1)")
            if mech == "ptr" or mech.startswith("ptr:"):
                warnings.append("Deprecated 'ptr' mechanism used (RFC 7208 §5.5)")

    return lookups, trace, warnings, has_loop


def _find_all_qualifier(record: str) -> str | None:
    for tok in record.split()[1:]:
        low = tok.lower()
        if low == "all":
            return "+"
        if len(low) == 4 and low.endswith("all") and low[0] in "+-~?":
            return low[0]
    return None


def check_spf(domain: str, resolver: DNSClient) -> CheckResult:
    """Audit SPF record presence, duplicates, 10-lookup limit, and all qualifier."""
    max_score = 25
    txt_records, err = _safe_query(resolver, domain, "TXT")
    if err:
        return CheckResult("SPF", "FAIL", f"DNS lookup failed: {err}", 0, max_score, hints=["Verify DNS connectivity and try again."], data={"error": err})

    spf_records = _extract_spf(txt_records)
    if not spf_records:
        return CheckResult(
            "SPF", "FAIL", "No SPF record found", 0, max_score,
            hints=[f"Add a TXT record at {domain} such as: v=spf1 mx -all (or include your mail provider)."],
            data={"records": []},
        )
    if len(spf_records) > 1:
        return CheckResult(
            "SPF", "FAIL", f"Multiple SPF records found ({len(spf_records)}) — RFC 7208 PermError", 5, max_score,
            details=[f"Record {i + 1}: {rec}" for i, rec in enumerate(spf_records)],
            hints=["Merge all SPF TXT records into a single 'v=spf1 ...' record; receivers fail SPF when >1 exist."],
            data={"records": spf_records, "duplicate": True},
        )

    record = spf_records[0]
    lookups, trace, warnings, has_loop = count_spf_lookups(domain, record, resolver)
    all_qual = _find_all_qualifier(record)
    has_redir = any(t.lower().startswith("redirect=") for t in record.split()[1:])

    details = [f"Record: {record}", f"DNS lookups: {lookups}/{SPF_MAX_DNS_LOOKUPS}"]
    if trace:
        details.append(f"Lookup chain: {', '.join(t.strip() for t in trace[:8])}")
    details.extend(f"Warning: {w}" for w in warnings)

    hints: list[str] = []
    score, status = max_score, "PASS"

    if has_loop:
        status, score = "FAIL", min(score, 5)
        hints.append("Remove the circular include/redirect loop in your SPF record.")
    if lookups > SPF_MAX_DNS_LOOKUPS:
        status, score = "FAIL", min(score, 5)
        hints.append(f"SPF exceeds the RFC 7208 limit ({lookups} > {SPF_MAX_DNS_LOOKUPS} DNS lookups). Remove unused includes or flatten mechanisms to ip4/ip6.")
    elif lookups >= 8:
        hints.append(f"SPF uses {lookups}/{SPF_MAX_DNS_LOOKUPS} DNS lookups; leave headroom before adding more includes.")

    if all_qual == "+":
        status, score = "FAIL", min(score, 5)
        hints.append("Replace '+all' with '-all' or '~all'; '+all' authorizes every IP on the internet.")
    elif all_qual == "?":
        status, score = ("WARN" if status == "PASS" else status), max(0, score - 8)
        hints.append("Replace neutral '?all' with '~all' (softfail) or '-all' (hardfail).")
    elif all_qual is None and not has_redir:
        status, score = ("WARN" if status == "PASS" else status), max(0, score - 8)
        hints.append("Append '-all' or '~all' to explicitly define how unauthorized senders are handled.")
    elif all_qual == "~":
        score = max(0, score - 2)

    if any("ptr" in w.lower() for w in warnings):
        status, score = ("WARN" if status == "PASS" else status), max(0, score - 3)
        hints.append("Replace deprecated 'ptr' mechanism with explicit ip4/ip6 or include.")

    qual_label = f"{all_qual}all" if all_qual else ("redirect" if has_redir else "no all")
    summary = f"Valid SPF ({qual_label}, {lookups}/{SPF_MAX_DNS_LOOKUPS} DNS lookups)"
    if status == "FAIL":
        if lookups > SPF_MAX_DNS_LOOKUPS:
            summary = f"SPF exceeds 10-lookup limit ({lookups}/{SPF_MAX_DNS_LOOKUPS})"
        elif all_qual == "+":
            summary = "SPF allows any sender (+all)"
        elif has_loop:
            summary = "SPF contains an include/redirect loop"

    return CheckResult(
        "SPF", status, summary, score, max_score, details=details, hints=hints,
        data={"record": record, "lookups": lookups, "max_lookups": SPF_MAX_DNS_LOOKUPS, "all_qualifier": all_qual, "has_loop": has_loop, "warnings": warnings},
    )


# --- DMARC (RFC 7489) ---

def check_dmarc(domain: str, resolver: DNSClient) -> CheckResult:
    """Audit _dmarc.<domain> TXT record, policy, pct, alignment, and reporting."""
    max_score = 25
    host = f"_dmarc.{domain}"
    txt_records, err = _safe_query(resolver, host, "TXT")
    if err:
        return CheckResult("DMARC", "FAIL", f"DNS lookup failed for {host}: {err}", 0, max_score, hints=["Verify DNS connectivity and try again."], data={"error": err})

    dmarc_records = [
        r.value.strip() for r in txt_records
        if re.match(r"^v\s*=\s*DMARC1(?:\s*;|$)", r.value.strip(), re.IGNORECASE)
    ]
    if not dmarc_records:
        return CheckResult(
            "DMARC", "FAIL", f"No DMARC record found at {host}", 0, max_score,
            hints=[f"Add a TXT record at {host}: v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"],
            data={"records": []},
        )
    if len(dmarc_records) > 1:
        return CheckResult(
            "DMARC", "FAIL", f"Multiple DMARC records found ({len(dmarc_records)})", 5, max_score,
            details=[f"Record {i + 1}: {rec}" for i, rec in enumerate(dmarc_records)],
            hints=[f"Keep only one v=DMARC1 TXT record at {host}."],
            data={"records": dmarc_records, "duplicate": True},
        )

    record = dmarc_records[0]
    tags = parse_tag_list(record)
    policy = tags.get("p", "").lower()
    sp = tags.get("sp", "").lower() or None
    adkim, aspf = tags.get("adkim", "r").lower(), tags.get("aspf", "r").lower()
    rua, ruf = tags.get("rua"), tags.get("ruf")
    pct_raw = tags.get("pct", "100")
    try:
        pct = int(pct_raw)
    except ValueError:
        pct = -1

    meta = [f"p={policy or 'missing'}"] + ([f"sp={sp}"] if sp else []) + [f"pct={pct_raw}", f"adkim={adkim}", f"aspf={aspf}"]
    details = [f"Record: {record}", "Policy: " + ", ".join(meta)]
    if rua:
        details.append(f"Aggregate reports (rua): {rua}")
    if ruf:
        details.append(f"Forensic reports (ruf): {ruf}")

    policy_map = {
        "reject": ("PASS", 25, []),
        "quarantine": ("PASS", 22, ["Consider upgrading to p=reject once DMARC reports show clean alignment."]),
        "none": ("WARN", 15, ["DMARC is in monitoring-only mode (p=none). Move to p=quarantine or p=reject to block spoofing."]),
    }
    if policy not in policy_map:
        return CheckResult(
            "DMARC", "FAIL", f"Invalid or missing DMARC policy (p={policy or 'missing'})", 5, max_score,
            details=details, hints=["Set a valid policy tag: p=none, p=quarantine, or p=reject."],
            data={"record": record, "tags": tags},
        )

    status, score, base_hints = policy_map[policy]
    hints = list(base_hints)
    if not (0 <= pct <= 100):
        status, score = ("WARN" if status == "PASS" else status), max(0, score - 4)
        hints.append(f"Fix invalid pct={pct_raw} value (must be 0..100).")
    elif pct < 100 and policy in ("quarantine", "reject"):
        status, score = ("WARN" if status == "PASS" else status), max(0, score - 3)
        hints.append(f"Policy only applies to {pct}% of messages (pct={pct}); raise to pct=100.")
    if not rua:
        score = max(0, score - 2)
        hints.append(f"Add rua=mailto:dmarc@{domain} to receive DMARC aggregate reports.")

    parts = [f"p={policy}"] + ([f"sp={sp}"] if sp else []) + ([f"pct={pct}%"] if 0 <= pct < 100 else [])
    parts.append("rua configured" if rua else "no rua reporting")
    return CheckResult(
        "DMARC", status, ", ".join(parts), score, max_score, details=details, hints=hints,
        data={"record": record, "policy": policy, "subdomain_policy": sp, "pct": pct, "adkim": adkim, "aspf": aspf, "rua": rua, "ruf": ruf},
    )


# --- DKIM (RFC 6376) + ASN.1 DER key-size inspector ---

def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValueError("Truncated DER header")
    tag, first, offset = data[offset], data[offset + 1], offset + 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0 or offset + n > len(data):
            raise ValueError("Invalid DER length")
        length = int.from_bytes(data[offset : offset + n], "big")
        offset += n
    end = offset + length
    if end > len(data):
        raise ValueError("Truncated DER value")
    return tag, data[offset:end], end


def estimate_dkim_key_bits(key_type: str, b64_key: str) -> int | None:
    """Estimate DKIM public key bit length from base64 `p=` tag."""
    cleaned = re.sub(r"\s+", "", b64_key)
    if not cleaned:
        return 0
    try:
        raw = base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=True)
    except Exception:
        return None
    if key_type.lower() == "ed25519":
        return len(raw) * 8

    # Parse SubjectPublicKeyInfo or bare RSAPublicKey DER
    try:
        tag, seq, _ = _read_der_tlv(raw, 0)
        if tag == 0x30:
            t1, v1, nxt = _read_der_tlv(seq, 0)
            if t1 == 0x02:
                return len(v1.lstrip(b"\x00")) * 8
            if t1 == 0x30 and nxt < len(seq):
                t2, v2, _ = _read_der_tlv(seq, nxt)
                if t2 == 0x03 and len(v2) > 1:
                    ti, vi, _ = _read_der_tlv(v2[1:], 0)
                    if ti == 0x30:
                        tm, vm, _ = _read_der_tlv(vi, 0)
                        if tm == 0x02:
                            return len(vm.lstrip(b"\x00")) * 8
    except ValueError:
        pass

    for size, bits in ((512, 4096), (256, 2048), (128, 1024), (64, 512)):
        if len(raw) >= size:
            return bits
    return None


def check_dkim(domain: str, resolver: DNSClient, *, selectors: Sequence[str] | None = None) -> CheckResult:
    """Audit DKIM records for explicit selectors or common default selectors."""
    max_score = 25
    explicit = bool(selectors)
    probe_list = list(selectors) if selectors else list(COMMON_DKIM_SELECTORS)
    found: list[dict[str, Any]] = []
    details, hints, errors = [], [], []

    for sel in probe_list:
        fqdn = f"{sel}._domainkey.{domain}"
        txt_recs, err = _safe_query(resolver, fqdn, "TXT")
        if err:
            errors.append(f"{sel}: {err}")
            continue
        for rec in txt_recs:
            tags = parse_tag_list(rec.value.strip())
            if "p" not in tags and tags.get("v", "").upper() != "DKIM1":
                continue
            ktype = tags.get("k", "rsa").lower()
            pub = tags.get("p", "")
            revoked = pub == ""
            bits = 0 if revoked else estimate_dkim_key_bits(ktype, pub)
            testing = "y" in tags.get("t", "").lower().split(":")
            found.append({
                "selector": sel, "fqdn": fqdn, "key_type": ktype,
                "bits": bits, "revoked": revoked, "testing": testing, "version": tags.get("v", "DKIM1"),
            })
            if revoked:
                details.append(f"{fqdn}: REVOKED (empty p=)")
            else:
                bit_str = f"{bits}-bit" if bits else "unknown size"
                details.append(f"{fqdn}: {ktype.upper()} {bit_str}{' [testing t=y]' if testing else ''}")
            break

    if not found:
        if explicit:
            return CheckResult(
                "DKIM", "FAIL", f"No DKIM record found for selector(s): {', '.join(probe_list)}", 0, max_score,
                details=[f"Checked: {', '.join(probe_list)}"] + errors,
                hints=["Verify the selector name (check the 's=' tag in a signed message's DKIM-Signature header)."],
                data={"probed": probe_list, "found": []},
            )
        return CheckResult(
            "DKIM", "WARN", f"No DKIM found on {len(probe_list)} common selectors", 0, max_score,
            details=[f"Auto-probed: {', '.join(probe_list)}"],
            hints=["Custom DKIM selectors cannot be listed via DNS. Re-run with --selector <name> (find 's=' in a DKIM-Signature email header)."],
            data={"probed": probe_list, "found": []},
        )

    active = [f for f in found if not f["revoked"]]
    if not active:
        return CheckResult(
            "DKIM", "FAIL", f"Only revoked DKIM key(s) found ({len(found)})", 5, max_score,
            details=details, hints=["Publish an active DKIM public key (non-empty p= tag)."],
            data={"probed": probe_list, "found": found},
        )

    strong = any((f["key_type"] == "ed25519" and (f["bits"] or 0) >= 256) or (f["bits"] or 0) >= 2048 for f in active)
    weak = any(f["bits"] is None or 1024 <= f["bits"] < 2048 for f in active)
    has_testing = any(f["testing"] for f in active)

    if strong:
        status, score = ("WARN", 20) if has_testing else ("PASS", max_score)
        if has_testing:
            hints.append("Remove t=y testing flag from DKIM record once deployment is verified.")
    elif weak:
        status, score = "WARN", 18
        hints.append("Upgrade 1024-bit RSA DKIM key(s) to 2048-bit for stronger security.")
    else:
        status, score = "FAIL", 5
        hints.append("DKIM key is shorter than 1024 bits and insecure; rotate immediately to 2048-bit.")

    sel_names = ", ".join(f["selector"] for f in active)
    return CheckResult(
        "DKIM", status, f"{len(active)} active key(s) found ({sel_names})", score, max_score,
        details=details, hints=hints, data={"probed": probe_list, "found": found},
    )


# --- PTR / FCrDNS ---

def check_ptr(ip: str, resolver: DNSClient) -> CheckResult:
    """Audit reverse DNS (PTR) and forward-confirmed reverse DNS (FCrDNS) for an IP."""
    max_score = 20
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return CheckResult("PTR", "FAIL", f"Invalid IP address: {ip}", 0, max_score, hints=["Provide a valid IPv4 or IPv6 address to --ip."], data={"ip": ip, "error": "invalid_ip"})

    rev_name = reverse_ip_name(str(addr))
    ptr_recs, err = _safe_query(resolver, rev_name, "PTR")
    if err:
        return CheckResult("PTR", "FAIL", f"Reverse DNS lookup failed: {err}", 0, max_score, hints=["Verify DNS connectivity and try again."], data={"ip": str(addr), "reverse": rev_name, "error": err})
    if not ptr_recs:
        return CheckResult(
            "PTR", "FAIL", f"No PTR record found for {addr}", 0, max_score,
            details=[f"Queried: {rev_name}"],
            hints=[f"Configure a PTR (reverse DNS) record for {addr} with your hosting/IP provider matching your mail server's HELO/EHLO hostname."],
            data={"ip": str(addr), "reverse": rev_name, "ptrs": [], "fcrdns": False},
        )

    fwd_type = "AAAA" if addr.version == 6 else "A"
    ptrs = [r.value.rstrip(".") for r in ptr_recs]
    confirmed: list[str] = []
    details = [f"IP: {addr} ({rev_name})"]
    for host in ptrs:
        fwd_recs, _ = _safe_query(resolver, host, fwd_type)
        fwd_ips = [r.value for r in fwd_recs]
        if any(ipaddress.ip_address(fi) == addr for fi in fwd_ips):
            confirmed.append(host)
            details.append(f"PTR {host} -> {fwd_type} {', '.join(fwd_ips)} (FCrDNS OK)")
        else:
            details.append(f"PTR {host} -> {fwd_type} {', '.join(fwd_ips) if fwd_ips else 'none'} (FCrDNS MISMATCH)")

    if confirmed:
        return CheckResult("PTR", "PASS", f"PTR {confirmed[0]} with valid FCrDNS", max_score, max_score, details=details, data={"ip": str(addr), "reverse": rev_name, "ptrs": ptrs, "fcrdns": True})
    return CheckResult(
        "PTR", "WARN", f"PTR {ptrs[0]} found, but forward {fwd_type} record does not match {addr}", 10, max_score,
        details=details, hints=[f"Point the {fwd_type} record of {ptrs[0]} back to {addr} for valid FCrDNS."],
        data={"ip": str(addr), "reverse": rev_name, "ptrs": ptrs, "fcrdns": False},
    )


# --- MTA-STS (RFC 8461) & TLS-RPT (RFC 8460) ---

def check_mta_sts(domain: str, resolver: DNSClient) -> CheckResult:
    """Audit optional _mta-sts.<domain> TXT record (RFC 8461)."""
    host = f"_mta-sts.{domain}"
    txt_records, err = _safe_query(resolver, host, "TXT")
    if err:
        return CheckResult(
            "MTA-STS", "INFO", f"DNS lookup failed for {host}: {err}", 0, 0,
            hints=["Verify DNS connectivity and try again."],
            data={"host": host, "configured": False, "error": err},
        )

    sts_records = [
        r.value.strip() for r in txt_records
        if re.match(r"^v\s*=\s*STSv1(?:\s*;|$)", r.value.strip(), re.IGNORECASE)
    ]
    if not sts_records:
        return CheckResult(
            "MTA-STS", "INFO", f"No MTA-STS record found at {host} (optional)", 0, 0,
            hints=[f"Publish a TXT record at {host} (e.g. 'v=STSv1; id=20250101T000000') and host /.well-known/mta-sts.txt to enforce inbound TLS."],
            data={"host": host, "configured": False, "records": []},
        )
    if len(sts_records) > 1:
        return CheckResult(
            "MTA-STS", "WARN", f"Multiple MTA-STS records found ({len(sts_records)})", 0, 0,
            details=[f"Record {i + 1}: {rec}" for i, rec in enumerate(sts_records)],
            hints=[f"Keep only one v=STSv1 TXT record at {host}."],
            data={"host": host, "configured": True, "records": sts_records, "duplicate": True},
        )

    record = sts_records[0]
    tags = parse_tag_list(record)
    sts_id = tags.get("id", "")
    details = [f"Record: {record}"]
    if not sts_id or not re.fullmatch(r"[A-Za-z0-9]{1,32}", sts_id):
        return CheckResult(
            "MTA-STS", "WARN", "Invalid MTA-STS record (missing or malformed id= tag)", 0, 0,
            details=details,
            hints=["Set an alphanumeric id= tag of 1-32 characters (e.g. 'v=STSv1; id=20250101000000')."],
            data={"host": host, "configured": True, "record": record, "id": sts_id or None},
        )

    return CheckResult(
        "MTA-STS", "PASS", f"MTA-STS configured (id={sts_id})", 0, 0,
        details=details,
        data={"host": host, "configured": True, "record": record, "id": sts_id},
    )


def check_tls_rpt(domain: str, resolver: DNSClient) -> CheckResult:
    """Audit optional _smtp._tls.<domain> TXT record (RFC 8460)."""
    host = f"_smtp._tls.{domain}"
    txt_records, err = _safe_query(resolver, host, "TXT")
    if err:
        return CheckResult(
            "TLS-RPT", "INFO", f"DNS lookup failed for {host}: {err}", 0, 0,
            hints=["Verify DNS connectivity and try again."],
            data={"host": host, "configured": False, "error": err},
        )

    rpt_records = [
        r.value.strip() for r in txt_records
        if re.match(r"^v\s*=\s*TLSRPTv1(?:\s*;|$)", r.value.strip(), re.IGNORECASE)
    ]
    if not rpt_records:
        return CheckResult(
            "TLS-RPT", "INFO", f"No TLS-RPT record found at {host} (optional)", 0, 0,
            hints=[f"Add a TXT record at {host} such as: v=TLSRPTv1; rua=mailto:tlsrpt@{domain}"],
            data={"host": host, "configured": False, "records": []},
        )
    if len(rpt_records) > 1:
        return CheckResult(
            "TLS-RPT", "WARN", f"Multiple TLS-RPT records found ({len(rpt_records)})", 0, 0,
            details=[f"Record {i + 1}: {rec}" for i, rec in enumerate(rpt_records)],
            hints=[f"Keep only one v=TLSRPTv1 TXT record at {host}."],
            data={"host": host, "configured": True, "records": rpt_records, "duplicate": True},
        )

    record = rpt_records[0]
    tags = parse_tag_list(record)
    rua_raw = tags.get("rua", "")
    uris = [u.strip() for u in rua_raw.split(",") if u.strip()]
    valid_uris = [u for u in uris if u.lower().startswith(("mailto:", "https:"))]
    details = [f"Record: {record}"]
    if not valid_uris:
        return CheckResult(
            "TLS-RPT", "WARN", "TLS-RPT record missing valid rua= reporting URI", 0, 0,
            details=details,
            hints=[f"Set rua= to a mailto: or https: URI (e.g. 'v=TLSRPTv1; rua=mailto:tlsrpt@{domain}')."],
            data={"host": host, "configured": True, "record": record, "rua": uris},
        )

    details.append(f"Reporting URI(s): {', '.join(valid_uris)}")
    return CheckResult(
        "TLS-RPT", "PASS", f"TLS-RPT configured ({len(valid_uris)} rua target(s))", 0, 0,
        details=details,
        data={"host": host, "configured": True, "record": record, "rua": valid_uris},
    )


# --- Audit orchestration ---

def score_to_grade(score: int) -> str:
    for threshold, grade in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= threshold:
            return grade
    return "F"


def run_audit(
    domain: str, resolver: DNSClient, *, selectors: Sequence[str] | None = None, ip: str | None = None
) -> AuditReport:
    """Run all deliverability checks and compute a 0-100 score."""
    clean = normalize_domain(domain)
    checks = [
        check_mx(clean, resolver),
        check_spf(clean, resolver),
        check_dmarc(clean, resolver),
        check_dkim(clean, resolver, selectors=selectors),
    ]
    if ip:
        checks.append(check_ptr(ip, resolver))
    checks.extend([
        check_mta_sts(clean, resolver),
        check_tls_rpt(clean, resolver),
    ])
    total = sum(c.max_score for c in checks)
    score = round(sum(c.score for c in checks) * 100 / total) if total else 0
    return AuditReport(clean, score, score_to_grade(score), checks)
