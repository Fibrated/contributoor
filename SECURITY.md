# Security Policy

## Read-Only GitHub Invariant

`contributoor` is strictly read-only against GitHub. The `GitHubTransport` trait exposes only `get_json` (REST `GET` to validated read-only repository paths) and `graphql_query` (validated by a lexical scanner that blocks `mutation`, `subscription`, and non-query top-level definitions). The CLI never forks repositories, pushes branches, comments on issues, or opens pull requests.

## Opt-In Script Execution

Repository guardrail scripts (`scripts/guardrails.sh` / `scripts/guardrails.ps1` or `.github/contributoor.toml` entries) are never executed automatically. Passing `--run-guardrails` prints the resolved script path first, verifies the path stays strictly confined inside the repository root, and enforces a timeout without invoking a shell wrapper.

## External Content Sanitization

`contributoor brief` strips Trojan-Source bidirectional control characters, zero-width characters, and Unicode tag characters from all external GitHub text, and wraps external content in explicit untrusted-content delimiters with marker-breakout neutralization.

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories for this repository rather than opening a public issue. Include reproduction steps and affected versions.
