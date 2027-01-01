# Changelog

All notable changes to `contributoor` are documented in this file.

## [0.3.0] - 2027-01-01

### Added
- **Agent-friendly `preflight` flags:** `--only-failures` (`-q` / `--quiet`) omits `PASS` lines across table, Markdown, and JSON while keeping true summary counts; `--from-commit` evaluates HEAD's commit subject and body directly from the single `git log -z` pass; `--draft` auto-loads `.contributoor/<slug>/PR_DRAFT.md` created by `contributoor brief`.
- **CLI-integrated agent skills (`skill print --cli` & `skill install`):** Added `assets/SKILL_CLI.md` with the deterministic 4-step `contributoor` workflow and `contributoor skill install [--cli] [--target agents|claude|codex] [--path <file>]` with versioned JSON output (`contributoor.skill/1`).
- **Deeper read-only `scout`:** Passed `--label` filters directly to GitHub GraphQL `issues(labels: $labels)` server-side (OR semantics, zero Search API rate-limit penalty) and added `--search <QUERY>` backed by read-only GraphQL `search(type: ISSUE)` with qualifier-injection neutralization to scan across all open issues in large repositories.
- **Live CI dogfooding of `action.yml`:** `.github/workflows/ci.yml` now dogfoods `uses: ./` on pull requests and validates the emitted SARIF 2.1.0 artifact.

## [0.2.0] - 2027-01-01

### Added
- **Reusable GitHub Action (`action.yml`):** Drop-in `uses: Fibrated/contributoor@v0` composite action supporting Linux, macOS, and Windows runners with SHA-256 archive verification, bot-PR skipping, detached PR-head checkout, and optional SARIF file export.
- **Verified installers (`install.sh`, `install.ps1`):** One-command HTTPS installers for Linux, macOS, and Windows that verify `SHA256SUMS` before installing.
- **Remote read-only PR auditing (`preflight --pr <owner/repo#N | url>`):** Inspects commits, diff patches, title, and body via read-only GitHub APIs while loading `.github/contributoor.toml` exclusively from the PR's base branch and sanitizing untrusted PR metadata.
- **Commit-level preflight checks & per-rule severity overrides:** `--check-commits`, `--require-dco`, `pr.check_commits`, `pr.require_dco`, and `[rules]` (`off` / `warn` / `fail`) in `.github/contributoor.toml` (reusing the existing single `git log -z` pass with zero extra git spawns).
- **`contributoor doctor`:** Checks `git`, `gh` CLI auth, active read-only transport, live GitHub REST/GraphQL rate-limit budget (or `--offline`), cache/config/state paths, and current repo `.github/contributoor.toml` validity (`contributoor.doctor/1`).
- **`contributoor ledger sync`:** Strictly read-only sync of tracked GitHub PR URLs to update local `ledger.json` stages (`OPEN`/`MERGED`/`CLOSED`) with `--dry-run` and `--all`.
- **Smarter `scout` filtering and weighting:** `--since <days>`, repeatable `--label` and `--exclude-label`, and `--weighted` (70/30 blend with repository receptiveness score, transparently shown in `--explain`).
- **Richer `rules` synthesis:** Detects DCO sign-off conventions, CLA/DCO workflows, and monorepo workspace scopes (`Cargo.toml` and `package.json`).
- **JSON Schema for `.github/contributoor.toml`:** Published `schemas/contributoor.contract.schema.json` referenced via `#:schema` in `init --contract` and `rules --format toml`.
- **Shell completions (`contributoor completions <shell>`):** Generates `bash`, `zsh`, `fish`, `powershell`, and `elvish` completions via `clap_complete`.
- **Supply-chain hardening:** Added `cargo-deny` enforcement in CI and SLSA build provenance attestations (`actions/attest-build-provenance`) in release builds.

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
