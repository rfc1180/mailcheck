# mailcheck

[![CI](https://github.com/rfc1180/mailcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/mailcheck/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Python CLI to audit email deliverability DNS records (**MX**, **SPF**, **DMARC**, **DKIM**, **PTR/FCrDNS**, **MTA-STS**, and **TLS-RPT**) using a built-in pure-Python RFC 1035 DNS-over-UDP/TCP client. No `dig`, no `dnspython`, no external packages required.

```text
$ mailcheck example.com --selector google --ip 192.0.2.10
mailcheck 0.2.0  example.com
Deliverability Score: 92/100 (A)  [##################--]

[PASS] MX     2 MX record(s), all resolved (25/25)
       10   mx1.example.com -> 192.0.2.10
       20   mx2.example.com -> 192.0.2.20
[PASS] SPF    Valid SPF (~all, 3/10 DNS lookups) (23/25)
       Record: v=spf1 include:_spf.example.com ip4:192.0.2.0/24 ~all
       DNS lookups: 3/10
       Lookup chain: include:_spf.example.com (+1), a (+1), mx (+1)
[WARN] DMARC  p=none, rua configured (15/25)
       Record: v=DMARC1; p=none; rua=mailto:dmarc@example.com
       Policy: p=none, pct=100, adkim=r, aspf=r
       Aggregate reports (rua): mailto:dmarc@example.com
       Hint: DMARC is in monitoring-only mode (p=none). Move to p=quarantine or p=reject to block spoofing.
[PASS] DKIM   1 active key(s) found (google) (25/25)
       google._domainkey.example.com: RSA 2048-bit
[PASS] PTR    PTR mx1.example.com with valid FCrDNS (20/20)
       IP: 192.0.2.10 (10.2.0.192.in-addr.arpa)
       PTR mx1.example.com -> A 192.0.2.10 (FCrDNS OK)

Summary: 4 passed, 1 warning(s), 0 failed
```

## Install

Requires Python 3.10+.

```bash
# Try instantly without installing (requires uv)
uvx --from git+https://github.com/rfc1180/mailcheck.git mailcheck --help

# Or install permanently
pip install git+https://github.com/rfc1180/mailcheck.git
```

Or run directly from a checkout without installing:

```bash
PYTHONPATH=src python3 -m mailcheck example.com
```

## Usage

```bash
# Basic domain audit (auto-probes common DKIM selectors)
mailcheck example.com

# Audit with explicit DKIM selector(s) and sending IP (PTR + FCrDNS)
mailcheck example.com --selector google,selector1 --ip 192.0.2.10

# Query a specific DNS resolver and emit JSON
mailcheck example.com --nameserver 1.1.1.1 --json

# Gate a CI pipeline on deliverability posture
mailcheck example.com --strict --min-score 85

# Compact one-line score and verdict for shell scripts
mailcheck example.com --quiet
```

See [examples/github-action.yml](examples/github-action.yml) for a ready-to-use GitHub Actions workflow and [examples/sample-report.json](examples/sample-report.json) for sample `--json` output.

## What It Checks

- **MX**: Presence, priority ordering, Null MX (`0 .`, RFC 7505) detection, and A/AAAA resolution for every MX host.
- **SPF (`v=spf1`)**: Presence, duplicate SPF record detection (RFC 7208 PermError), recursive `include:` / `redirect=` / `a` / `mx` / `ptr` / `exists` DNS lookup counting against the 10-lookup limit, loop detection, and `all` qualifier strength (`-all`, `~all`, `?all`, `+all`).
- **DMARC (`_dmarc.<domain>`)**: Policy (`p=reject|quarantine|none`), subdomain policy (`sp=`), percentage (`pct=`), alignment (`adkim`, `aspf`), and reporting addresses (`rua`, `ruf`).
- **DKIM (`<selector>._domainkey.<domain>`)**: Explicit `--selector` or auto-probe of common selectors (`default`, `google`, `selector1`, `selector2`, `k1`, `s1`, `mail`, `dkim`), revoked key detection (`p=`), RSA/Ed25519 key bit-length inspection, and `t=y` testing flag check.
- **PTR / FCrDNS (`--ip`)**: Reverse DNS lookup (IPv4 & IPv6) and Forward-Confirmed Reverse DNS verification.
- **MTA-STS (`_mta-sts.<domain>`)**: Optional RFC 8461 TXT record (`v=STSv1; id=...`) presence, duplicate, and `id=` syntax check (informational, does not penalize core score when omitted).
- **TLS-RPT (`_smtp._tls.<domain>`)**: Optional RFC 8460 TXT record (`v=TLSRPTv1; rua=...`) presence, duplicate, and `mailto:`/`https:` reporting URI check (informational, does not penalize core score when omitted).

## Flags

| Flag | Description |
| --- | --- |
| `-s, --selector NAME` | DKIM selector(s) to probe (repeatable or comma-separated). |
| `--ip IP` | Sending IPv4/IPv6 address to verify PTR and FCrDNS. |
| `-n, --nameserver IP` | Custom DNS server IP (repeatable; defaults to `/etc/resolv.conf`). |
| `--timeout SEC` | DNS query timeout in seconds (default: `3.0`). |
| `--json` | Output structured JSON report. |
| `-q, --quiet` | Compact one-line score and verdict output (`<domain> <score>/100 <grade> <verdict>`) for scripts. |
| `--strict` | Fail (exit `1`) if any check returns `WARN` or `FAIL`. |
| `--min-score N` | Fail (exit `1`) if deliverability score is below `N` (`0`–`100`). |
| `--no-color` | Disable ANSI colors (also respects non-empty `NO_COLOR` per [no-color.org](https://no-color.org/)). |
| `--mcp` | Run as a zero-dependency MCP stdio server (`mailcheck_audit`). |
| `-V, --version` | Print version and exit. |

## Use as an MCP Server (Cursor / Claude / Codex)

`mailcheck` ships with a built-in zero-dependency MCP stdio server so AI agents can audit MX, SPF, DKIM, DMARC, and PTR records directly:

```json
{
  "mcpServers": {
    "mailcheck": {
      "command": "mailcheck",
      "args": ["--mcp"]
    }
  }
}
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Audit passed (no `FAIL` checks, and meets `--strict` / `--min-score` if set). |
| `1` | Audit failed (one or more `FAIL` checks, `WARN` under `--strict`, or score below `--min-score`). |
| `2` | Invalid arguments or usage error. |

## Related

- [certwatch](https://github.com/rfc1180/certwatch) — bulk TLS/SSL certificate & expiry monitor
- [httpprobe](https://github.com/rfc1180/httpprobe) — concurrent HTTP/API latency profiler & CI SLA gate

## License

MIT — see [LICENSE](LICENSE).
