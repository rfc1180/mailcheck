"""Email deliverability DNS audit checks (MX, SPF, DMARC, DKIM, PTR) and scoring."""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field
import ipaddress
import re
from typing import Any, Protocol, Sequence

from mailcheck.dns import DNSError, DNSRecord, reverse_ip_name

COMMON_DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "mail",
    "dkim",
)

SPF_MAX_DNS_LOOKUPS = 10


class DNSClient(Protocol):
    """Minimal protocol required by audit checks (satisfied by mailcheck.dns.Resolver)."""

    def query(self, name: str, rtype: str) -> list[DNSRecord]: ...


@dataclass
class CheckResult:
    """Result of an individual deliverability check."""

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
    """Complete deliverability audit report for a domain."""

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
    """Normalize a user-provided domain, URL, or email address to a clean hostname."""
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
    """Query DNS and return (records, error_message)."""
    try:
        return resolver.query(name, rtype), None
    except DNSError as exc:
        return [], str(exc)


# ---------------------------------------------------------------------------
# MX check
# ---------------------------------------------------------------------------


def check_mx(domain: str, resolver: DNSClient) -> CheckResult:
    """Audit MX records, priority order, Null MX (RFC 7505), and host resolution."""
    max_score = 25
    records, err = _safe_query(resolver, domain, "MX")
    if err:
        return CheckResult(
            name="MX",
            status="FAIL",
            summary=f"DNS lookup failed: {err}",
            score=0,
            max_score=max_score,
            hints=["Verify the domain exists and the configured nameserver is reachable."],
            data={"error": err},
        )

    if not records:
        a_recs, _ = _safe_query(resolver, domain, "A")
        aaaa_recs, _ = _safe_query(resolver, domain, "AAAA")
        fallback_ips = [r.value for r in a_recs] + [r.value for r in aaaa_recs]
        if fallback_ips:
            return CheckResult(
                name="MX",
                status="WARN",
                summary="No MX records; implicit A/AAAA fallback only",
                score=10,
                max_score=max_score,
                details=[f"Implicit fallback hosts: {', '.join(fallback_ips)}"],
                hints=[
                    f"Add explicit MX records for {domain} instead of relying on RFC 5321 A/AAAA fallback."
                ],
                data={"records": [], "fallback_ips": fallback_ips},
            )
        return CheckResult(
            name="MX",
            status="FAIL",
            summary="No MX records found",
            score=0,
            max_score=max_score,
            hints=[
                f"Publish at least one MX record for {domain} (or Null MX '0 .' if it does not receive mail)."
            ],
            data={"records": []},
        )

    sorted_mx = sorted(
        records,
        key=lambda r: (r.priority if r.priority is not None else 65535, r.value.lower()),
    )

    # RFC 7505 Null MX: single record with priority 0 and exchange "."
    if len(sorted_mx) == 1 and sorted_mx[0].priority == 0 and sorted_mx[0].value in (".", ""):
        return CheckResult(
            name="MX",
            status="WARN",
            summary="Null MX (0 .) configured (RFC 7505: domain rejects inbound mail)",
            score=15,
            max_score=max_score,
            details=["0 . (explicitly does not accept email)"],
            hints=[
                "This is intentional for send-only or parked domains; otherwise replace with real MX hosts."
            ],
            data={"null_mx": True, "records": [{"priority": 0, "host": ".", "ips": []}]},
        )

    details: list[str] = []
    hints: list[str] = []
    mx_data: list[dict[str, Any]] = []
    unresolved: list[str] = []

    for rec in sorted_mx:
        host = rec.value.rstrip(".")
        prio = rec.priority if rec.priority is not None else 0
        a_recs, _ = _safe_query(resolver, host, "A")
        aaaa_recs, _ = _safe_query(resolver, host, "AAAA")
        ips = [r.value for r in a_recs] + [r.value for r in aaaa_recs]
        mx_data.append({"priority": prio, "host": host, "ips": ips})
        if ips:
            shown = ", ".join(ips[:3]) + (f" (+{len(ips) - 3} more)" if len(ips) > 3 else "")
            details.append(f"{prio:<4} {host} -> {shown}")
        else:
            unresolved.append(host)
            details.append(f"{prio:<4} {host} -> UNRESOLVED (no A/AAAA)")

    if len(unresolved) == len(sorted_mx):
        return CheckResult(
            name="MX",
            status="FAIL",
            summary=f"{len(sorted_mx)} MX record(s) found, but none resolve to A/AAAA",
            score=5,
            max_score=max_score,
            details=details,
            hints=[f"Ensure MX target(s) ({', '.join(unresolved)}) have valid A or AAAA records."],
            data={"records": mx_data, "unresolved": unresolved},
        )

    if unresolved:
        hints.append(f"Fix or remove unresolved MX host(s): {', '.join(unresolved)}.")
        return CheckResult(
            name="MX",
            status="WARN",
            summary=f"{len(sorted_mx)} MX record(s), {len(unresolved)} unresolved",
            score=15,
            max_score=max_score,
            details=details,
            hints=hints,
            data={"records": mx_data, "unresolved": unresolved},
        )

    return CheckResult(
        name="MX",
        status="PASS",
        summary=f"{len(sorted_mx)} MX record(s), all resolved",
        score=max_score,
        max_score=max_score,
        details=details,
        hints=hints,
        data={"records": mx_data, "unresolved": []},
    )


# ---------------------------------------------------------------------------
# SPF check (RFC 7208)
# ---------------------------------------------------------------------------


def _extract_spf_records(txt_records: Sequence[DNSRecord]) -> list[str]:
    result: list[str] = []
    for rec in txt_records:
        val = rec.value.strip()
        lower = val.lower()
        if lower == "v=spf1" or lower.startswith("v=spf1 "):
            result.append(val)
    return result


def _parse_spf_tokens(record: str) -> list[str]:
    return [tok for tok in record.strip().split() if tok]


def count_spf_lookups(
    domain: str,
    record: str,
    resolver: DNSClient,
    *,
    _visited: set[str] | None = None,
) -> tuple[int, list[str], list[str], bool]:
    """Recursively count RFC 7208 DNS-querying SPF mechanisms and modifiers.

    Returns (lookup_count, trace, warnings, has_loop).
    """
    visited = set(_visited) if _visited is not None else set()
    visited.add(domain.lower())

    tokens = _parse_spf_tokens(record)[1:]  # skip v=spf1
    lookups = 0
    trace: list[str] = []
    warnings: list[str] = []
    has_loop = False

    for token in tokens:
        lower = token.lower()

        # Modifiers: redirect=<domain>, exp=<domain>
        if "=" in lower and not lower.startswith(("+", "-", "~", "?")):
            mod_name, mod_val = lower.split("=", 1)
            if mod_name == "redirect":
                lookups += 1
                target = mod_val.strip().rstrip(".")
                trace.append(f"redirect={target} (+1)")
                if target in visited:
                    has_loop = True
                    warnings.append(f"SPF redirect loop detected involving {target}")
                    continue
                sub_txt, err = _safe_query(resolver, target, "TXT")
                if err:
                    warnings.append(f"Failed to resolve redirect={target}: {err}")
                    continue
                sub_spfs = _extract_spf_records(sub_txt)
                if len(sub_spfs) == 1:
                    sub_count, sub_trace, sub_warn, sub_loop = count_spf_lookups(
                        target, sub_spfs[0], resolver, _visited=visited
                    )
                    lookups += sub_count
                    trace.extend(f"  {line}" for line in sub_trace)
                    warnings.extend(sub_warn)
                    has_loop = has_loop or sub_loop
                elif len(sub_spfs) > 1:
                    warnings.append(f"Redirect target {target} has multiple SPF records")
                else:
                    warnings.append(f"Redirect target {target} has no SPF record")
            continue

        # Strip optional qualifier (+, -, ~, ?)
        mech = lower[1:] if lower[0] in "+-~?" else lower

        if mech.startswith("include:"):
            lookups += 1
            target = mech.split(":", 1)[1].strip().rstrip(".")
            trace.append(f"include:{target} (+1)")
            if target in visited:
                has_loop = True
                warnings.append(f"SPF include loop detected involving {target}")
                continue
            sub_txt, err = _safe_query(resolver, target, "TXT")
            if err:
                warnings.append(f"Failed to resolve include:{target}: {err}")
                continue
            sub_spfs = _extract_spf_records(sub_txt)
            if len(sub_spfs) == 1:
                sub_count, sub_trace, sub_warn, sub_loop = count_spf_lookups(
                    target, sub_spfs[0], resolver, _visited=visited
                )
                lookups += sub_count
                trace.extend(f"  {line}" for line in sub_trace)
                warnings.extend(sub_warn)
                has_loop = has_loop or sub_loop
            elif len(sub_spfs) > 1:
                warnings.append(f"Included domain {target} has multiple SPF records")
            else:
                warnings.append(f"Included domain {target} has no SPF record")
        elif mech == "a" or mech.startswith(("a:", "a/")):
            lookups += 1
            trace.append(f"{token} (+1)")
        elif mech == "mx" or mech.startswith(("mx:", "mx/")):
            lookups += 1
            trace.append(f"{token} (+1)")
        elif mech == "ptr" or mech.startswith("ptr:"):
            lookups += 1
            trace.append(f"{token} (+1)")
            warnings.append("Deprecated 'ptr' mechanism used (RFC 7208 §5.5)")
        elif mech.startswith("exists:"):
            lookups += 1
            trace.append(f"{token} (+1)")

    return lookups, trace, warnings, has_loop


def _find_all_qualifier(record: str) -> str | None:
    """Return the qualifier for the `all` mechanism ('-', '~', '?', '+') or None."""
    for token in _parse_spf_tokens(record)[1:]:
        lower = token.lower()
        if lower == "all":
            return "+"
        if len(lower) == 4 and lower.endswith("all") and lower[0] in "+-~?":
            return lower[0]
    return None


def _has_redirect(record: str) -> bool:
    return any(tok.lower().startswith("redirect=") for tok in _parse_spf_tokens(record)[1:])


def check_spf(domain: str, resolver: DNSClient) -> CheckResult:
    """Audit SPF record presence, duplicates, 10-lookup limit, and all qualifier."""
    max_score = 25
    txt_records, err = _safe_query(resolver, domain, "TXT")
    if err:
        return CheckResult(
            name="SPF",
            status="FAIL",
            summary=f"DNS lookup failed: {err}",
            score=0,
            max_score=max_score,
            hints=["Verify DNS connectivity and try again."],
            data={"error": err},
        )

    spf_records = _extract_spf_records(txt_records)
    if not spf_records:
        return CheckResult(
            name="SPF",
            status="FAIL",
            summary="No SPF record found",
            score=0,
            max_score=max_score,
            hints=[
                f"Add a TXT record at {domain} such as: v=spf1 mx -all (or include your mail provider)."
            ],
            data={"records": []},
        )

    if len(spf_records) > 1:
        return CheckResult(
            name="SPF",
            status="FAIL",
            summary=f"Multiple SPF records found ({len(spf_records)}) — RFC 7208 PermError",
            score=5,
            max_score=max_score,
            details=[f"Record {i + 1}: {rec}" for i, rec in enumerate(spf_records)],
            hints=[
                "Merge all SPF TXT records into a single 'v=spf1 ...' record; receivers fail SPF when >1 exist."
            ],
            data={"records": spf_records, "duplicate": True},
        )

    record = spf_records[0]
    lookups, trace, warnings, has_loop = count_spf_lookups(domain, record, resolver)
    all_qual = _find_all_qualifier(record)
    has_redir = _has_redirect(record)

    details = [f"Record: {record}", f"DNS lookups: {lookups}/{SPF_MAX_DNS_LOOKUPS}"]
    if trace:
        details.append(f"Lookup chain: {', '.join(t.strip() for t in trace[:8])}")
    for w in warnings:
        details.append(f"Warning: {w}")

    hints: list[str] = []
    score = max_score
    status = "PASS"

    if has_loop:
        status = "FAIL"
        score = min(score, 5)
        hints.append("Remove the circular include/redirect loop in your SPF record.")

    if lookups > SPF_MAX_DNS_LOOKUPS:
        status = "FAIL"
        score = min(score, 5)
        hints.append(
            f"SPF exceeds the RFC 7208 limit ({lookups} > {SPF_MAX_DNS_LOOKUPS} DNS lookups). "
            "Remove unused includes or flatten mechanisms to ip4/ip6."
        )
    elif lookups >= 8:
        hints.append(
            f"SPF uses {lookups}/{SPF_MAX_DNS_LOOKUPS} DNS lookups; leave headroom before adding more includes."
        )

    if all_qual == "+":
        status = "FAIL"
        score = min(score, 5)
        hints.append("Replace '+all' with '-all' or '~all'; '+all' authorizes every IP on the internet.")
    elif all_qual == "?":
        if status == "PASS":
            status = "WARN"
        score = max(0, score - 8)
        hints.append("Replace neutral '?all' with '~all' (softfail) or '-all' (hardfail).")
    elif all_qual is None and not has_redir:
        if status == "PASS":
            status = "WARN"
        score = max(0, score - 8)
        hints.append("Append '-all' or '~all' to explicitly define how unauthorized senders are handled.")
    elif all_qual == "~":
        score = max(0, score - 2)

    if any("ptr" in w.lower() for w in warnings):
        if status == "PASS":
            status = "WARN"
        score = max(0, score - 3)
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
        name="SPF",
        status=status,
        summary=summary,
        score=score,
        max_score=max_score,
        details=details,
        hints=hints,
        data={
            "record": record,
            "lookups": lookups,
            "max_lookups": SPF_MAX_DNS_LOOKUPS,
            "all_qualifier": all_qual,
            "has_loop": has_loop,
            "warnings": warnings,
        },
    )


# ---------------------------------------------------------------------------
# DMARC check (RFC 7489)
# ---------------------------------------------------------------------------


def parse_tag_list(record: str) -> dict[str, str]:
    """Parse semicolon-separated tag=value DNS records (DMARC / DKIM)."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        item = part.strip()
        if not item or "=" not in item:
            continue
        key, val = item.split("=", 1)
        tags[key.strip().lower()] = val.strip()
    return tags


def check_dmarc(domain: str, resolver: DNSClient) -> CheckResult:
    """Audit _dmarc.<domain> TXT record, policy, pct, alignment, and reporting."""
    max_score = 25
    dmarc_host = f"_dmarc.{domain}"
    txt_records, err = _safe_query(resolver, dmarc_host, "TXT")
    if err:
        return CheckResult(
            name="DMARC",
            status="FAIL",
            summary=f"DNS lookup failed for {dmarc_host}: {err}",
            score=0,
            max_score=max_score,
            hints=["Verify DNS connectivity and try again."],
            data={"error": err},
        )

    dmarc_records = [
        r.value.strip()
        for r in txt_records
        if re.match(r"^v\s*=\s*DMARC1(?:\s*;|$)", r.value.strip(), re.IGNORECASE)
    ]

    if not dmarc_records:
        return CheckResult(
            name="DMARC",
            status="FAIL",
            summary=f"No DMARC record found at {dmarc_host}",
            score=0,
            max_score=max_score,
            hints=[
                f"Add a TXT record at {dmarc_host}: v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"
            ],
            data={"records": []},
        )

    if len(dmarc_records) > 1:
        return CheckResult(
            name="DMARC",
            status="FAIL",
            summary=f"Multiple DMARC records found ({len(dmarc_records)})",
            score=5,
            max_score=max_score,
            details=[f"Record {i + 1}: {rec}" for i, rec in enumerate(dmarc_records)],
            hints=[f"Keep only one v=DMARC1 TXT record at {dmarc_host}."],
            data={"records": dmarc_records, "duplicate": True},
        )

    record = dmarc_records[0]
    tags = parse_tag_list(record)
    policy = tags.get("p", "").lower()
    sp = tags.get("sp", "").lower() or None
    adkim = tags.get("adkim", "r").lower()
    aspf = tags.get("aspf", "r").lower()
    rua = tags.get("rua")
    ruf = tags.get("ruf")

    pct_raw = tags.get("pct", "100")
    try:
        pct = int(pct_raw)
    except ValueError:
        pct = -1

    details = [f"Record: {record}"]
    meta_parts = [f"p={policy or 'missing'}"]
    if sp:
        meta_parts.append(f"sp={sp}")
    meta_parts.append(f"pct={pct_raw}")
    meta_parts.append(f"adkim={adkim}")
    meta_parts.append(f"aspf={aspf}")
    details.append("Policy: " + ", ".join(meta_parts))
    if rua:
        details.append(f"Aggregate reports (rua): {rua}")
    if ruf:
        details.append(f"Forensic reports (ruf): {ruf}")

    hints: list[str] = []

    if policy == "reject":
        status = "PASS"
        score = 25
    elif policy == "quarantine":
        status = "PASS"
        score = 22
        hints.append("Consider upgrading to p=reject once DMARC reports show clean alignment.")
    elif policy == "none":
        status = "WARN"
        score = 15
        hints.append(
            "DMARC is in monitoring-only mode (p=none). Move to p=quarantine or p=reject to block spoofing."
        )
    else:
        return CheckResult(
            name="DMARC",
            status="FAIL",
            summary=f"Invalid or missing DMARC policy (p={policy or 'missing'})",
            score=5,
            max_score=max_score,
            details=details,
            hints=["Set a valid policy tag: p=none, p=quarantine, or p=reject."],
            data={"record": record, "tags": tags},
        )

    if pct < 0 or pct > 100:
        if status == "PASS":
            status = "WARN"
        score = max(0, score - 4)
        hints.append(f"Fix invalid pct={pct_raw} value (must be 0..100).")
    elif pct < 100 and policy in ("quarantine", "reject"):
        if status == "PASS":
            status = "WARN"
        score = max(0, score - 3)
        hints.append(f"Policy only applies to {pct}% of messages (pct={pct}); raise to pct=100.")

    if not rua:
        score = max(0, score - 2)
        hints.append(f"Add rua=mailto:dmarc@{domain} to receive DMARC aggregate reports.")

    summary = f"p={policy}"
    if sp:
        summary += f", sp={sp}"
    if pct != 100 and 0 <= pct <= 100:
        summary += f", pct={pct}%"
    summary += ", rua configured" if rua else ", no rua reporting"

    return CheckResult(
        name="DMARC",
        status=status,
        summary=summary,
        score=score,
        max_score=max_score,
        details=details,
        hints=hints,
        data={
            "record": record,
            "policy": policy,
            "subdomain_policy": sp,
            "pct": pct,
            "adkim": adkim,
            "aspf": aspf,
            "rua": rua,
            "ruf": ruf,
        },
    )


# ---------------------------------------------------------------------------
# DKIM check (RFC 6376) + pure-Python ASN.1 DER RSA key-size inspector
# ---------------------------------------------------------------------------


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read a single ASN.1 DER tag-length-value item."""
    if offset >= len(data):
        raise ValueError("Unexpected end of DER data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        num_bytes = first & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise ValueError("Invalid DER length")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    end = offset + length
    if end > len(data):
        raise ValueError("Truncated DER value")
    return tag, data[offset:end], end


def estimate_dkim_key_bits(key_type: str, b64_key: str) -> int | None:
    """Estimate DKIM public key bit length from base64 `p=` tag."""
    cleaned = re.sub(r"\s+", "", b64_key)
    if not cleaned:
        return 0
    padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None

    ktype = key_type.lower()
    if ktype == "ed25519":
        return len(raw) * 8

    # Parse SubjectPublicKeyInfo (SEQUENCE { AlgorithmIdentifier, BIT STRING (RSAPublicKey) })
    # or bare RSAPublicKey (SEQUENCE { INTEGER modulus, INTEGER exponent }).
    try:
        tag, seq_val, _ = _read_der_tlv(raw, 0)
        if tag == 0x30:
            t1, v1, next_off = _read_der_tlv(seq_val, 0)
            if t1 == 0x02:
                # Bare RSAPublicKey: first element is INTEGER modulus
                modulus = v1.lstrip(b"\x00")
                return len(modulus) * 8
            if t1 == 0x30 and next_off < len(seq_val):
                # SubjectPublicKeyInfo: second element is BIT STRING
                t2, v2, _ = _read_der_tlv(seq_val, next_off)
                if t2 == 0x03 and len(v2) > 1:
                    inner = v2[1:]  # skip unused-bits byte
                    ti, vi, _ = _read_der_tlv(inner, 0)
                    if ti == 0x30:
                        tm, vm, _ = _read_der_tlv(vi, 0)
                        if tm == 0x02:
                            modulus = vm.lstrip(b"\x00")
                            return len(modulus) * 8
    except ValueError:
        pass

    # Fallback heuristic for non-standard DER encodings
    if len(raw) >= 512:
        return 4096
    if len(raw) >= 256:
        return 2048
    if len(raw) >= 128:
        return 1024
    if len(raw) >= 64:
        return 512
    return None


def check_dkim(
    domain: str,
    resolver: DNSClient,
    *,
    selectors: Sequence[str] | None = None,
) -> CheckResult:
    """Audit DKIM records for explicit selectors or common default selectors."""
    max_score = 25
    explicit = bool(selectors)
    probe_list = list(selectors) if selectors else list(COMMON_DKIM_SELECTORS)

    found: list[dict[str, Any]] = []
    details: list[str] = []
    hints: list[str] = []
    errors: list[str] = []

    for sel in probe_list:
        fqdn = f"{sel}._domainkey.{domain}"
        txt_recs, err = _safe_query(resolver, fqdn, "TXT")
        if err:
            errors.append(f"{sel}: {err}")
            continue
        for rec in txt_recs:
            raw = rec.value.strip()
            tags = parse_tag_list(raw)
            if "p" not in tags and tags.get("v", "").upper() != "DKIM1":
                continue
            ktype = tags.get("k", "rsa").lower()
            pub = tags.get("p", "")
            revoked = pub == ""
            bits = 0 if revoked else estimate_dkim_key_bits(ktype, pub)
            testing = "y" in tags.get("t", "").lower().split(":")
            entry = {
                "selector": sel,
                "fqdn": fqdn,
                "key_type": ktype,
                "bits": bits,
                "revoked": revoked,
                "testing": testing,
                "version": tags.get("v", "DKIM1"),
            }
            found.append(entry)
            if revoked:
                details.append(f"{sel}._domainkey.{domain}: REVOKED (empty p=)")
            else:
                bit_str = f"{bits}-bit" if bits else "unknown size"
                flags_str = " [testing t=y]" if testing else ""
                details.append(f"{sel}._domainkey.{domain}: {ktype.upper()} {bit_str}{flags_str}")
            break

    if not found:
        if explicit:
            return CheckResult(
                name="DKIM",
                status="FAIL",
                summary=f"No DKIM record found for selector(s): {', '.join(probe_list)}",
                score=0,
                max_score=max_score,
                details=[f"Checked: {', '.join(probe_list)}"] + errors,
                hints=[
                    "Verify the selector name (check the 's=' tag in a signed message's DKIM-Signature header)."
                ],
                data={"probed": probe_list, "found": []},
            )
        return CheckResult(
            name="DKIM",
            status="WARN",
            summary=f"No DKIM found on {len(probe_list)} common selectors",
            score=0,
            max_score=max_score,
            details=[f"Auto-probed: {', '.join(probe_list)}"],
            hints=[
                "Custom DKIM selectors cannot be listed via DNS. Re-run with --selector <name> "
                "(find 's=' in a DKIM-Signature email header)."
            ],
            data={"probed": probe_list, "found": []},
        )

    active = [f for f in found if not f["revoked"]]
    if not active:
        return CheckResult(
            name="DKIM",
            status="FAIL",
            summary=f"Only revoked DKIM key(s) found ({len(found)})",
            score=5,
            max_score=max_score,
            details=details,
            hints=["Publish an active DKIM public key (non-empty p= tag)."],
            data={"probed": probe_list, "found": found},
        )

    strong = False
    weak_1024 = False
    insecure = False
    has_testing = any(f["testing"] for f in active)

    for entry in active:
        bits = entry["bits"]
        ktype = entry["key_type"]
        if ktype == "ed25519" and bits and bits >= 256:
            strong = True
        elif bits is None:
            weak_1024 = True
        elif bits >= 2048:
            strong = True
        elif bits >= 1024:
            weak_1024 = True
        else:
            insecure = True

    if strong:
        status = "WARN" if has_testing else "PASS"
        score = 20 if has_testing else max_score
        if has_testing:
            hints.append("Remove t=y testing flag from DKIM record once deployment is verified.")
    elif weak_1024:
        status = "WARN"
        score = 18
        hints.append("Upgrade 1024-bit RSA DKIM key(s) to 2048-bit for stronger security.")
    elif insecure:
        status = "FAIL"
        score = 5
        hints.append("DKIM key is shorter than 1024 bits and insecure; rotate immediately to 2048-bit.")
    else:
        status = "WARN"
        score = 15

    sel_names = ", ".join(f["selector"] for f in active)
    summary = f"{len(active)} active key(s) found ({sel_names})"
    return CheckResult(
        name="DKIM",
        status=status,
        summary=summary,
        score=score,
        max_score=max_score,
        details=details,
        hints=hints,
        data={"probed": probe_list, "found": found},
    )


# ---------------------------------------------------------------------------
# PTR / FCrDNS check
# ---------------------------------------------------------------------------


def check_ptr(ip: str, resolver: DNSClient) -> CheckResult:
    """Audit reverse DNS (PTR) and forward-confirmed reverse DNS (FCrDNS) for an IP."""
    max_score = 20
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return CheckResult(
            name="PTR",
            status="FAIL",
            summary=f"Invalid IP address: {ip}",
            score=0,
            max_score=max_score,
            hints=["Provide a valid IPv4 or IPv6 address to --ip."],
            data={"ip": ip, "error": "invalid_ip"},
        )

    rev_name = reverse_ip_name(str(addr))
    ptr_recs, err = _safe_query(resolver, rev_name, "PTR")
    if err:
        return CheckResult(
            name="PTR",
            status="FAIL",
            summary=f"Reverse DNS lookup failed: {err}",
            score=0,
            max_score=max_score,
            hints=["Verify DNS connectivity and try again."],
            data={"ip": str(addr), "reverse": rev_name, "error": err},
        )

    if not ptr_recs:
        return CheckResult(
            name="PTR",
            status="FAIL",
            summary=f"No PTR record found for {addr}",
            score=0,
            max_score=max_score,
            details=[f"Queried: {rev_name}"],
            hints=[
                f"Configure a PTR (reverse DNS) record for {addr} with your hosting/IP provider "
                "matching your mail server's HELO/EHLO hostname."
            ],
            data={"ip": str(addr), "reverse": rev_name, "ptrs": [], "fcrdns": False},
        )

    fwd_type = "AAAA" if addr.version == 6 else "A"
    ptrs = [r.value.rstrip(".") for r in ptr_recs]
    confirmed: list[str] = []
    details = [f"IP: {addr} ({rev_name})"]

    for host in ptrs:
        fwd_recs, _ = _safe_query(resolver, host, fwd_type)
        fwd_ips = [r.value for r in fwd_recs]
        matched = any(ipaddress.ip_address(fi) == addr for fi in fwd_ips)
        if matched:
            confirmed.append(host)
            details.append(f"PTR {host} -> {fwd_type} {', '.join(fwd_ips)} (FCrDNS OK)")
        else:
            shown = ", ".join(fwd_ips) if fwd_ips else "none"
            details.append(f"PTR {host} -> {fwd_type} {shown} (FCrDNS MISMATCH)")

    if confirmed:
        return CheckResult(
            name="PTR",
            status="PASS",
            summary=f"PTR {confirmed[0]} with valid FCrDNS",
            score=max_score,
            max_score=max_score,
            details=details,
            hints=[],
            data={"ip": str(addr), "reverse": rev_name, "ptrs": ptrs, "fcrdns": True},
        )

    return CheckResult(
        name="PTR",
        status="WARN",
        summary=f"PTR {ptrs[0]} found, but forward {fwd_type} record does not match {addr}",
        score=10,
        max_score=max_score,
        details=details,
        hints=[f"Point the {fwd_type} record of {ptrs[0]} back to {addr} for valid FCrDNS."],
        data={"ip": str(addr), "reverse": rev_name, "ptrs": ptrs, "fcrdns": False},
    )


# ---------------------------------------------------------------------------
# Audit orchestration & grading
# ---------------------------------------------------------------------------


def score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def run_audit(
    domain: str,
    resolver: DNSClient,
    *,
    selectors: Sequence[str] | None = None,
    ip: str | None = None,
) -> AuditReport:
    """Run all deliverability checks and compute a 0-100 score."""
    clean_domain = normalize_domain(domain)
    checks = [
        check_mx(clean_domain, resolver),
        check_spf(clean_domain, resolver),
        check_dmarc(clean_domain, resolver),
        check_dkim(clean_domain, resolver, selectors=selectors),
    ]
    if ip:
        checks.append(check_ptr(ip, resolver))

    earned = sum(c.score for c in checks)
    total = sum(c.max_score for c in checks)
    normalized = round((earned * 100) / total) if total else 0
    return AuditReport(
        domain=clean_domain,
        score=normalized,
        grade=score_to_grade(normalized),
        checks=checks,
    )
