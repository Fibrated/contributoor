# Changelog

All notable changes to `contributoor` are documented in this file.

## [0.1.0] - 2026-12-31

### Added
- `targets`: bundled community-neutral presets (`small-teams`, `rust`, `python`, `typescript`) and user `targets.toml` filtering with table, Markdown, and versioned JSON output.
- `health`: bounded-concurrency repository receptiveness scoring (`0-100`, `PRIME|GOOD|SELECTIVE|HARD`) with `--explain` factor breakdown.
- `scout`: parallel open-issue ranking filtering competing PRs and skip labels, with neutral `--platform auto|windows|macos|linux|any` matching and `--explain`.
- `rules`: empirical `RepoContract` synthesis from repo docs, `.github/contributoor.toml`, workflows, and the last 25 merged PRs (`text`, `json`, `toml`).
- `brief`: Trojan-Source bidi/invisible-character stripping and untrusted-content fencing for `BRIEF.md`, tailored `PR_DRAFT.md`, and `contract.json`.
- `preflight`: zero-flag local PR quality gate across subdirectories and git worktrees covering git hygiene, diff scope, debug artifacts, secret/local-path leak detection, oversized binaries, lockfile churn, anti-slop PR prose checks, opt-in confined `--run-guardrails` execution, `--strict`, SARIF 2.1.0, and GitHub Actions annotations.
- `ledger`: atomic local contribution pipeline tracker (`add`, `list`, `update`, `stats`) in the platform state directory.
- `init` and `skill print`: user config / `.github/contributoor.toml` bootstrapping and standalone generic pro-OSS `SKILL.md`.
- Type-enforced read-only `GitHubTransport` (`gh` CLI or pure-Rust `ureq` + `rustls`) with lexical GraphQL validation and atomic TTL + ETag caching.
