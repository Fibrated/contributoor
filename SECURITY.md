# Security Policy

## Read-Only GitHub Invariant

`contributoor` is strictly read-only against GitHub. The `GitHubTransport` trait exposes only `get_json` (REST `GET` to validated read-only repository and `rate_limit` paths) and `graphql_query` (validated by a lexical scanner that blocks `mutation`, `subscription`, and non-query top-level definitions). The CLI never forks repositories, pushes branches, comments on issues, or opens pull requests.

## Remote PR Audits & Contract Isolation

Both `contributoor preflight --pr <target>` and the composite GitHub Action (`action.yml`) load `.github/contributoor.toml` exclusively from the pull request's base branch (`baseRefName`), never from the untrusted PR head branch, so an incoming PR cannot weaken repository rules or inject guardrail scripts. Remote PR titles, filenames, commit subjects, and diff snippets are stripped of terminal escape sequences and Trojan-Source bidirectional controls before display.

## Opt-In Script Execution

Repository guardrail scripts (`scripts/guardrails.sh` / `scripts/guardrails.ps1` or `.github/contributoor.toml` entries) are never executed automatically. Passing `--run-guardrails` prints the resolved script path first, verifies the path stays strictly confined inside the repository root, and enforces a timeout without invoking a shell wrapper.

## External Content Sanitization

`contributoor brief` strips Trojan-Source bidirectional control characters, zero-width characters, and Unicode tag characters from all external GitHub text, and wraps external content in explicit untrusted-content delimiters with marker-breakout neutralization.

## Release Integrity

Tagged releases publish `SHA256SUMS` and GitHub SLSA build provenance attestations. `action.yml`, `install.sh`, and `install.ps1` verify SHA-256 checksums before extracting or executing downloaded binaries.

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories for this repository rather than opening a public issue. Include reproduction steps and affected versions.
