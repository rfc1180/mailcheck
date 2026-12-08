"""Command-line interface and zero-dependency MCP stdio server for mailcheck."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Mapping, Sequence, TextIO

from mailcheck import __version__
from mailcheck.checks import AuditReport, DNSClient, run_audit
from mailcheck.dns import Resolver

_RESET, _BOLD, _DIM = "\033[0m", "\033[1m", "\033[2m"
_GREEN, _YELLOW, _RED, _CYAN = "\033[32m", "\033[33m", "\033[31m", "\033[36m"
_STATUS_COLOR = {"PASS": _GREEN + _BOLD, "WARN": _YELLOW + _BOLD, "FAIL": _RED + _BOLD}

PROTOCOL_VERSION = "2024-11-05"
MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "mailcheck_audit",
        "description": (
            "Audit email deliverability DNS records (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and optional PTR/FCrDNS) "
            "for a domain, email address, or URL, returning a 0-100 score and actionable hints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Domain name, email address, or URL to audit."},
                "selectors": {"type": "array", "items": {"type": "string"}, "description": "Optional DKIM selectors to probe."},
                "ip": {"type": "string", "description": "Optional sending IPv4/IPv6 address to verify PTR and FCrDNS."},
                "nameservers": {"type": "array", "items": {"type": "string"}, "description": "Optional custom DNS server IPs."},
                "timeout": {"type": "number", "default": 3.0, "description": "DNS query timeout in seconds."},
            },
            "required": ["domain"],
            "additionalProperties": False,
        },
    }
]


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_RESET}" if enabled else text


def _score_color(score: int) -> str:
    return (_GREEN if score >= 80 else _YELLOW if score >= 55 else _RED) + _BOLD


def should_use_color(
    *, no_color: bool = False, stream: TextIO | None = None, env: Mapping[str, str] | None = None
) -> bool:
    """Return True when ANSI colors should be emitted (respects --no-color and NO_COLOR)."""
    if no_color:
        return False
    environ = os.environ if env is None else env
    if environ.get("NO_COLOR"):
        return False
    target = sys.stdout if stream is None else stream
    return bool(getattr(target, "isatty", lambda: False)())


def format_quiet(
    report: AuditReport, *, strict: bool = False, min_score: int | None = None
) -> str:
    """Render a compact one-line score and verdict summary for scripts."""
    code = evaluate_exit_code(report, strict=strict, min_score=min_score)
    if code != 0:
        verdict = "FAIL"
    elif any(c.status == "WARN" for c in report.checks):
        verdict = "WARN"
    else:
        verdict = "PASS"
    return f"{report.domain} {report.score}/100 {report.grade} {verdict}"


def format_report(report: AuditReport, *, color: bool = False) -> str:
    """Render an AuditReport as a human-readable terminal table."""
    sc = _score_color(report.score)
    filled = round(report.score / 5)
    bar = "#" * filled + "-" * (20 - filled)
    lines = [
        f"{_paint(f'mailcheck {__version__}', _BOLD, color)}  {_paint(report.domain, _CYAN + _BOLD, color)}",
        f"Deliverability Score: {_paint(f'{report.score}/100 ({report.grade})', sc, color)}  {_paint(f'[{bar}]', sc, color)}",
        "",
    ]
    for chk in report.checks:
        badge = _paint(f"[{chk.status:<4}]", _STATUS_COLOR.get(chk.status, _CYAN + _BOLD), color)
        name_col = _paint(f"{chk.name:<7}", _BOLD, color)
        pts_text = f"({chk.score}/{chk.max_score})" if chk.max_score > 0 else "(info)"
        pts = _paint(pts_text, _DIM, color)
        lines.append(f"{badge} {name_col} {chk.summary} {pts}")
        lines.extend(f"       {d}" for d in chk.details)
        lines.extend(f"       {_paint('Hint:', _YELLOW, color)} {h}" for h in chk.hints)

    counts = {s: sum(c.status == s for c in report.checks) for s in ("PASS", "WARN", "FAIL", "INFO")}
    summary = f"Summary: {counts['PASS']} passed, {counts['WARN']} warning(s), {counts['FAIL']} failed"
    if counts["INFO"]:
        summary += f", {counts['INFO']} info"
    lines.extend(["", _paint(summary, _BOLD, color)])
    return "\n".join(lines)


def _parse_selectors(raw: Sequence[str] | None) -> list[str] | None:
    if not raw:
        return None
    out: list[str] = []
    for item in raw:
        for part in item.split(","):
            s = part.strip()
            if s and s not in out:
                out.append(s)
    return out or None


def evaluate_exit_code(
    report: AuditReport, *, strict: bool = False, min_score: int | None = None
) -> int:
    """Compute CI-friendly exit code (0 = ok, 1 = failed checks/threshold)."""
    if any(c.status == "FAIL" for c in report.checks):
        return 1
    if strict and any(c.status == "WARN" for c in report.checks):
        return 1
    if min_score is not None and report.score < min_score:
        return 1
    return 0


# --- MCP stdio server ---

def _rpc(req_id: Any, *, result: Any = None, error: tuple[int, str] | None = None) -> dict[str, Any]:
    if error is not None:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": error[0], "message": error[1]}}
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def handle_request(request: dict[str, Any], *, resolver: DNSClient | None = None) -> dict[str, Any] | None:
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}

    if not isinstance(method, str):
        return _rpc(req_id, error=(-32600, "Invalid Request: missing method"))
    if req_id is None and method.startswith("notifications/"):
        return None
    if method == "initialize":
        return _rpc(req_id, result={
            "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mailcheck", "version": __version__},
        })
    if method == "ping":
        return _rpc(req_id, result={})
    if method == "tools/list":
        return _rpc(req_id, result={"tools": MCP_TOOLS})
    if method == "tools/call":
        name, arguments = params.get("name"), params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _rpc(req_id, error=(-32602, "Invalid params: arguments must be an object"))
        if name != "mailcheck_audit":
            return _rpc(req_id, error=(-32602, f"Unknown tool: {name}"))
        try:
            domain = str(arguments["domain"])
            selectors = [str(s) for s in arguments["selectors"]] if arguments.get("selectors") else None
            ip = str(arguments["ip"]) if arguments.get("ip") else None
            nameservers = [str(n) for n in arguments["nameservers"]] if arguments.get("nameservers") else None
            timeout = float(arguments.get("timeout", 3.0))
            client = resolver or Resolver(nameservers=nameservers, timeout=timeout)
            text, is_error = json.dumps(run_audit(domain, client, selectors=selectors, ip=ip).to_dict(), indent=2), False
        except Exception as exc:
            text, is_error = json.dumps({"error": str(exc)}), True
        return _rpc(req_id, result={"content": [{"type": "text", "text": text}], "isError": is_error})

    return None if req_id is None else _rpc(req_id, error=(-32601, f"Method not found: {method}"))


def serve_stdio(
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    *,
    resolver: DNSClient | None = None,
) -> int:
    inp, out = in_stream or sys.stdin, out_stream or sys.stdout
    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = _rpc(None, error=(-32700, f"Parse error: {exc.msg}"))
        else:
            resp = handle_request(req, resolver=resolver) if isinstance(req, dict) else _rpc(None, error=(-32600, "Invalid Request"))
        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()
    return 0


# --- CLI entrypoint ---

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mailcheck",
        description="Audit email deliverability DNS records (MX, SPF, DKIM, DMARC, PTR, MTA-STS, TLS-RPT).",
    )
    p.add_argument("domain", nargs="?", help="Domain, email address, or URL to audit.")
    p.add_argument("-s", "--selector", action="append", help="DKIM selector(s) (repeatable or comma-separated).")
    p.add_argument("--ip", help="Sending IPv4/IPv6 address to verify PTR and FCrDNS.")
    p.add_argument("-n", "--nameserver", action="append", help="Custom DNS server IP (repeatable).")
    p.add_argument("--timeout", type=float, default=3.0, help="DNS timeout in seconds (default: 3.0).")
    p.add_argument("--json", action="store_true", dest="json_output", help="Output structured JSON.")
    p.add_argument("-q", "--quiet", action="store_true", help="Compact one-line score and verdict output for scripts.")
    p.add_argument("--strict", action="store_true", help="Exit 1 on any WARN or FAIL.")
    p.add_argument("--min-score", type=int, metavar="N", help="Exit 1 if score is below N (0-100).")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    p.add_argument("--mcp", action="store_true", help="Run as an MCP stdio server (mailcheck_audit).")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Sequence[str] | None = None, *, resolver: DNSClient | None = None) -> int:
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

    client = resolver or Resolver(nameservers=args.nameserver, timeout=args.timeout)
    try:
        report = run_audit(args.domain, client, selectors=_parse_selectors(args.selector), ip=args.ip)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    exit_code = evaluate_exit_code(report, strict=args.strict, min_score=args.min_score)
    if args.json_output:
        print(json.dumps(report.to_dict(), indent=2))
    elif args.quiet:
        print(format_quiet(report, strict=args.strict, min_score=args.min_score))
    else:
        use_color = should_use_color(no_color=args.no_color)
        print(format_report(report, color=use_color))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
