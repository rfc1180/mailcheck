# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Optional **MTA-STS** (`_mta-sts.<domain>`, RFC 8461) and **TLS-RPT** (`_smtp._tls.<domain>`, RFC 8460) informational DNS checks.
- `-q` / `--quiet` CLI flag for compact one-line score and verdict output in scripts.
- Explicit `should_use_color()` helper following the [NO_COLOR](https://no-color.org/) standard (only non-empty `NO_COLOR` disables ANSI color).
- Example GitHub Actions workflow (`examples/github-action.yml`) and sample JSON report (`examples/sample-report.json`).
- Offline unit tests covering MTA-STS, TLS-RPT, `--quiet`, and `NO_COLOR`.

## [0.2.0] - 2026-12-08

### Added

- Built-in zero-dependency MCP stdio server (`mailcheck --mcp`) exposing the `mailcheck_audit` tool.
- GitHub Actions release workflow and `uvx` instant-install instructions.

### Changed

- Simplified and tightened core DNS, audit, and CLI modules while keeping zero external dependencies.

## [0.1.0] - 2026-12-08

### Added

- Initial release of `mailcheck` with pure-Python RFC 1035 DNS-over-UDP/TCP client.
- Audit checks and 0–100 scoring for **MX**, **SPF**, **DMARC**, **DKIM**, and **PTR/FCrDNS**.
- Human-readable terminal table, `--json` output, and CI gate flags (`--strict`, `--min-score`).

[Unreleased]: https://github.com/rfc1180/mailcheck/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/rfc1180/mailcheck/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/rfc1180/mailcheck/releases/tag/v0.1.0
