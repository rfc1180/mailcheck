"""Zero-dependency Model Context Protocol (MCP) stdio server for mailcheck."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from mailcheck import __version__
from mailcheck.checks import DNSClient, run_audit
from mailcheck.dns import Resolver

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "mailcheck_audit",
        "description": (
            "Audit email deliverability DNS records (MX, SPF, DKIM, DMARC, and optional PTR/FCrDNS) "
            "for a domain, email address, or URL, returning a 0-100 score and actionable hints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Domain name, email address, or URL to audit.",
                },
                "selectors": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional DKIM selectors to probe (defaults to common selectors).",
                },
                "ip": {
                    "type": "string",
                    "description": "Optional sending IPv4/IPv6 address to verify PTR and FCrDNS.",
                },
                "nameservers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional custom DNS server IPs to query.",
                },
                "timeout": {
                    "type": "number",
                    "default": 3.0,
                    "description": "DNS query timeout in seconds.",
                },
            },
            "required": ["domain"],
            "additionalProperties": False,
        },
    }
]


def handle_request(
    request: dict[str, Any],
    *,
    resolver: DNSClient | None = None,
) -> dict[str, Any] | None:
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}

    if not isinstance(method, str):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing method"},
        }

    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_version = params.get("protocolVersion") or PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mailcheck", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: arguments must be an object"},
            }
        if name != "mailcheck_audit":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {name}"},
            }

        try:
            domain = str(arguments["domain"])
            selectors = [str(s) for s in arguments["selectors"]] if arguments.get("selectors") else None
            ip = str(arguments["ip"]) if arguments.get("ip") else None
            nameservers = [str(n) for n in arguments["nameservers"]] if arguments.get("nameservers") else None
            timeout = float(arguments.get("timeout", 3.0))
            client = resolver or Resolver(nameservers=nameservers, timeout=timeout)
            report = run_audit(domain, client, selectors=selectors, ip=ip)
            text, is_error = json.dumps(report.to_dict(), indent=2), False
        except Exception as exc:
            text, is_error = json.dumps({"error": str(exc)}), True

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": is_error,
            },
        }

    if req_id is None:
        return None

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    *,
    resolver: DNSClient | None = None,
) -> int:
    inp = in_stream or sys.stdin
    out = out_stream or sys.stdout

    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc.msg}"},
            }
        else:
            if not isinstance(req, dict):
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"},
                }
            else:
                resp = handle_request(req, resolver=resolver)

        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()

    return 0
