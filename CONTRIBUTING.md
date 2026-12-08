# Contributing to mailcheck

Thanks for your interest in contributing to `mailcheck`!

## Core Principles

- **Zero external runtime dependencies**: `mailcheck` relies strictly on the Python 3.10+ standard library. Do not add third-party packages to `pyproject.toml`.
- **Deterministic offline tests**: All unit tests must run without live network or DNS access using mock resolvers and wire-format fixtures.
- **RFC accuracy**: Cite relevant RFCs (e.g. RFC 1035, 6376, 7208, 7489, 7505, 8460, 8461) when changing DNS parsing or audit scoring logic.

## Development Setup

```bash
git clone https://github.com/rfc1180/mailcheck.git
cd mailcheck
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

You can run the CLI directly from the source tree:

```bash
PYTHONPATH=src python3 -m mailcheck example.com
```

## Pull Request Checklist

1. Keep changes focused and atomic.
2. Add or update unit tests in `tests/` covering new behavior and edge cases.
3. Verify the full test suite passes on Python 3.10+.
4. Update `README.md` and `CHANGELOG.md` if you add or change user-facing flags or checks.
5. Open a pull request describing the motivation, behavior change, and test coverage.
