"""Command-line interface for mailcheck."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from mailcheck import __version__
from mailcheck.checks import AuditReport, DNSClient, run_audit
from mailcheck.dns import Resolver
from mailcheck.mcp_server import serve_stdio

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_GREEN = "\033[32m"
ANSI_YELLOW = "\033[33m"
ANSI_RED = "\033[31m"
ANSI_CYAN = "\033[36m"


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


def _color(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{ANSI_RESET}" if enabled else text


def _status_badge(status: str, color: bool) -> str:
    padded = f"[{status:<4}]"
    if status == "PASS":
        return _color(padded, ANSI_GREEN + ANSI_BOLD, color)
    if status == "WARN":
        return _color(padded, ANSI_YELLOW + ANSI_BOLD, color)
    if status == "FAIL":
        return _color(padded, ANSI_RED + ANSI_BOLD, color)
    return _color(padded, ANSI_CYAN + ANSI_BOLD, color)


def _score_color(score: int) -> str:
    if score >= 80:
        return ANSI_GREEN + ANSI_BOLD
    if score >= 55:
        return ANSI_YELLOW + ANSI_BOLD
    return ANSI_RED + ANSI_BOLD


def format_report(report: AuditReport, *, color: bool = False) -> str:
    """Render an AuditReport as a clean, human-readable terminal table."""
    lines: list[str] = []
    title = _color(f"mailcheck {__version__}", ANSI_BOLD, color)
    domain_str = _color(report.domain, ANSI_CYAN + ANSI_BOLD, color)
    score_str = _color(f"{report.score}/100 ({report.grade})", _score_color(report.score), color)

    filled = round(report.score / 5)
    bar = "#" * filled + "-" * (20 - filled)
    bar_str = _color(f"[{bar}]", _score_color(report.score), color)

    lines.append(f"{title}  {domain_str}")
    lines.append(f"Deliverability Score: {score_str}  {bar_str}")
    lines.append("")

    for chk in report.checks:
        badge = _status_badge(chk.status, color)
        name_col = _color(f"{chk.name:<6}", ANSI_BOLD, color)
        pts = _color(f"({chk.score}/{chk.max_score})", ANSI_DIM, color)
        lines.append(f"{badge} {name_col} {chk.summary} {pts}")
        for detail in chk.details:
            lines.append(f"       {detail}")
        for hint in chk.hints:
            prefix = _color("Hint:", ANSI_YELLOW, color)
            lines.append(f"       {prefix} {hint}")

    passed = sum(1 for c in report.checks if c.status == "PASS")
    warned = sum(1 for c in report.checks if c.status == "WARN")
    failed = sum(1 for c in report.checks if c.status == "FAIL")
    lines.append("")
    summary_line = f"Summary: {passed} passed, {warned} warning(s), {failed} failed"
    lines.append(_color(summary_line, ANSI_BOLD, color))
    return "\n".join(lines)


def _parse_selectors(raw_selectors: Sequence[str] | None) -> list[str] | None:
    if not raw_selectors:
        return None
    result: list[str] = []
    for item in raw_selectors:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in result:
                result.append(cleaned)
    return result or None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailcheck",
        description=(
            "Audit email deliverability DNS records (MX, SPF, DKIM, DMARC, PTR) "
            "using a built-in pure-Python DNS client."
        ),
    )
    parser.add_argument(
        "domain",
        nargs="?",
        help="Domain name to audit (also accepts an email address or URL).",
    )
    parser.add_argument(
        "-s",
        "--selector",
        action="append",
        help="DKIM selector(s) to probe (repeatable or comma-separated). "
        "Defaults to probing common selectors.",
    )
    parser.add_argument(
        "--ip",
        help="Optional sending IPv4/IPv6 address to verify reverse DNS (PTR) and FCrDNS.",
    )
    parser.add_argument(
        "-n",
        "--nameserver",
        action="append",
        help="Custom DNS server IP to query (repeatable). Defaults to /etc/resolv.conf.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="DNS query timeout in seconds (default: 3.0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output structured JSON report.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any check returns WARN or FAIL.",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        metavar="N",
        help="Exit with code 1 if deliverability score is below N (0-100).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Run mailcheck as a zero-dependency MCP stdio server (exposes mailcheck_audit).",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def evaluate_exit_code(
    report: AuditReport,
    *,
    strict: bool = False,
    min_score: int | None = None,
) -> int:
    """Compute CI-friendly exit code (0 = ok, 1 = failed checks/threshold)."""
    if any(c.status == "FAIL" for c in report.checks):
        return 1
    if strict and any(c.status == "WARN" for c in report.checks):
        return 1
    if min_score is not None and report.score < min_score:
        return 1
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    resolver: DNSClient | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.mcp:
        return serve_stdio(resolver=resolver)

    if not args.domain:
        parser.print_usage(sys.stderr)
        print("mailcheck: error: the following arguments are required: domain", file=sys.stderr)
        return 2

    if args.min_score is not None and not (0 <= args.min_score <= 100):
        print("Error: --min-score must be between 0 and 100.", file=sys.stderr)
        return 2

    if args.timeout <= 0:
        print("Error: --timeout must be greater than 0.", file=sys.stderr)
        return 2

    selectors = _parse_selectors(args.selector)
    client = resolver or Resolver(nameservers=args.nameserver, timeout=args.timeout)

    try:
        report = run_audit(args.domain, client, selectors=selectors, ip=args.ip)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json_output:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report(report, color=_use_color(args.no_color)))

    return evaluate_exit_code(report, strict=args.strict, min_score=args.min_score)


if __name__ == "__main__":
    sys.exit(main())
