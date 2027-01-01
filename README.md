# contributoor

[![CI](https://github.com/Fibrated/contributoor/actions/workflows/ci.yml/badge.svg)](https://github.com/Fibrated/contributoor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Fibrated/contributoor)](https://github.com/Fibrated/contributoor/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](Cargo.toml)

A fast, auditable, strictly read-only open-source contribution CLI written in Rust.

Small open-source teams spend more time closing noisy drive-by pull requests than merging real fixes. `contributoor` flips that workflow: measure which repositories actively merge external fixes, rank open issues with zero competing PRs, synthesize a repository's written and unwritten PR rules from real docs and merged PRs, generate Trojan-Source-sanitized briefs, and run a deterministic PR preflight gate locally, in CI, or read-only against any open GitHub PR.

![contributoor preflight demo](assets/demo.svg)

- **Read-only by construction:** never forks, pushes, comments, opens PRs, or runs GraphQL mutations/subscriptions. Enforced at the `GitHubTransport` boundary (`get_json` and lexically validated read-only `graphql_query` only).
- **Lean, auditable Rust:** `#![forbid(unsafe_code)]`, minimal pure-Rust dependencies with `rustls` TLS (enforced by `cargo-deny` in CI: zero `tokio`, zero OpenSSL, zero `reqwest`, zero AI/LLM wrappers), single ~5 MiB native binary.
- **Zero-flag preflight everywhere:** runs from any subdirectory or git worktree, audits remote pull requests read-only (`--pr owner/repo#N`), loads `.github/contributoor.toml` (with published JSON Schema), checks commit subjects and DCO sign-off, catches secrets, leaked local paths, stray debug prints, and AI-slop PR prose, and emits terminal tables, Markdown, versioned JSON, SARIF 2.1.0, or GitHub Actions annotations.
- **Supply-chain & content safety:** release archives publish `SHA256SUMS` and SLSA build provenance attestations; `install.sh`, `install.ps1`, and `action.yml` verify SHA-256 checksums before execution; repo guardrail scripts run only on explicit `--run-guardrails` with path confinement and timeout; external GitHub text in `brief` is stripped of Trojan-Source bidi/invisible controls and wrapped in untrusted-content fences.

## Install

### Shell / PowerShell installer (SHA-256 verified)

Linux and macOS:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Fibrated/contributoor/main/install.sh | bash
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/Fibrated/contributoor/main/install.ps1 | iex
```

### Cargo / binstall

```sh
cargo binstall contributoor
```

Or build from source (Rust 1.85+):

```sh
cargo install --git https://github.com/Fibrated/contributoor --locked
```

Prebuilt archives (`x86_64` and `aarch64` for Linux, macOS, and Windows), `SHA256SUMS`, and build provenance attestations are published on [GitHub Releases](https://github.com/Fibrated/contributoor/releases/latest).

## GitHub Action

Drop `contributoor` into any repository workflow to gate pull requests without writing custom shell scripts:

```yaml
name: PR Preflight

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      - uses: Fibrated/contributoor@v0
        with:
          check-commits: "true"
          strict: "false"
```

Optional inputs: `version` (default `latest`), `base`, `title`, `body`, `format` (`github|sarif|table|markdown|json`), `strict`, `only-failures`, `check-commits`, `require-dco`, `skip-bots` (default `true`), `run-guardrails` (default `false`), and `sarif-file` (for GitHub Code Scanning uploads).

## Using with Coding Agents

`contributoor` is designed for both humans and coding agents (Claude Code, Codex, OpenCode, Gemini CLI): every command emits versioned JSON (`--format json`), uses clean exit codes (`0` pass / `1` blocked / `2` error), strips Trojan-Source bidi controls, and fences untrusted GitHub text in `brief`.

Install the CLI-integrated contributor skill in one command:

```sh
contributoor skill install --cli --target agents   # or: --target claude | --target codex
```

Or add this snippet to your project's `AGENTS.md` / `CLAUDE.md`:

```markdown
Before opening a pull request, run:
`contributoor preflight --check-commits --from-commit --only-failures --format json`
Fix every `FAIL` finding (and verify `git diff` is clean and minimal) before pushing.
```

## Commands

All target-taking commands accept `owner/repo`, `owner/repo#123`, or full GitHub URLs. GitHub queries automatically use an authenticated `gh` CLI or fall back to pure-Rust HTTP (`GITHUB_TOKEN` / `GH_TOKEN`) with local TTL + ETag caching (`--transport auto|gh|http`, `--no-cache`, `--cache-ttl`).

| Command | Purpose |
|---|---|
| `contributoor targets` | List bundled presets (`small-teams`, `rust`, `python`, `typescript`) or user `targets.toml` |
| `contributoor health [TARGET ...]` | Parallel receptiveness scoring (`0-100`, `PRIME\|GOOD\|SELECTIVE\|HARD`) with `--explain` |
| `contributoor scout [TARGET ...]` | Parallel open-issue ranking (`--search`, `--weighted`, `--since`, `--label`, `--exclude-label`, `--platform`) |
| `contributoor rules <target>` | Synthesize a repo's PR contract (titles, headings, DCO, workspace scopes, CLA/triage workflows) |
| `contributoor brief <target>` | Write sanitized `BRIEF.md`, tailored `PR_DRAFT.md`, and `contract.json` into `.contributoor/` |
| `contributoor preflight` | Local or remote (`--pr`) PR gate (`--check-commits`, `--require-dco`, `--from-commit`, `--draft`, `--only-failures`, `--sarif-out`) |
| `contributoor ledger` | Track local contributions (`add`, `list`, `update`, `stats`, read-only `sync`) |
| `contributoor doctor` | Verify `git`/`gh`, active transport, live GitHub rate-limit budget, cache/state paths, and repo contract |
| `contributoor init` | Bootstrap user `targets.toml` or repository `.github/contributoor.toml` (`--contract`) |
| `contributoor completions <shell>` | Print shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`) |
| `contributoor skill` | Print (`print [--cli]`) or install (`install [--cli]`) the pro-OSS `SKILL.md` |

## Usage Examples

```sh
# Check environment, GitHub rate-limit budget, cache, and local repo contract
contributoor doctor

# List bundled presets or filter user targets
contributoor targets --preset rust

# Score repository receptiveness in parallel with per-factor breakdown
contributoor health astral-sh/ruff sharkdp/fd --explain

# Rank open issues with zero competing PRs, weighted by repo receptiveness
contributoor scout --preset small-teams --weighted --since 30 --label bug --explain

# Search across all open issues in a large repo by keywords
contributoor scout astral-sh/ruff --search "windows panic" --label bug --format json

# Synthesize a repo's empirical PR contract as text, JSON, or .github/contributoor.toml
contributoor rules astral-sh/ruff --format toml

# Write sanitized BRIEF.md, PR_DRAFT.md, and contract.json into .contributoor/
contributoor brief owner/repo#123

# Run local PR preflight gate (works zero-flag from any subdirectory or git worktree)
contributoor preflight
contributoor preflight --check-commits --draft --title "fix(cli): quote windows paths" --only-failures
contributoor preflight --check-commits --from-commit --only-failures --format json

# Audit an existing GitHub pull request strictly read-only
contributoor preflight --pr owner/repo#42 --check-commits

# Track contributions locally and sync remote PR merge/close status read-only
contributoor ledger add owner/repo#123 "Quote windows paths" --stage pr-open --pr-url https://github.com/owner/repo/pull/456
contributoor ledger sync

# Bootstrap user targets.toml or repo .github/contributoor.toml (with JSON Schema directive)
contributoor init
contributoor init --contract

# Generate shell completions
contributoor completions zsh > "${fpath[1]}/_contributoor"
```

## Preflight Gate Example

```text
$ contributoor preflight --title "Fixed whitespace bug" --body-file PR_DRAFT.md
=== CONTRIBUTOOR PREFLIGHT ===
Base: main | Contract: defaults

[PASS] git-branch: On topic branch `fix/empty-path`.
[PASS] git-clean: Working tree is clean.
[PASS] git-rebase: 1 clean non-merge commit(s) ahead of `main`.
[PASS] diff-scope: Focused diff: +1/-1 across 1 file(s).
[FAIL] diff-debug-artifacts: Detected 1 stray debug statement(s) or merge conflict marker(s) in added lines.
       - lib.rs: Rust dbg! macro -> pub fn parse(s: &str) -> bool { dbg!(s); !s.trim().is_empty() }
[PASS] diff-secrets: No high-confidence secrets or private keys in diff.
[PASS] diff-local-paths: No leaked local filesystem paths in diff.
[FAIL] pr-title-format: PR title does not follow `type(scope): summary`: `Fixed whitespace bug`.
       - Expected prefixes: feat, fix, docs, chore, refactor, test, perf, ci, build.
[PASS] pr-placeholders: No template placeholders or leftover HTML comments.
[FAIL] pr-checklist: Found 1 unchecked checklist item(s) (`- [ ]`). Only include checks you actually ran.
[PASS] pr-brevity: Concise PR description (22 words).
[FAIL] anti-slop-prose: Detected AI-style buzzword fluff (comprehensive, robust, seamlessly, this pull request aims to, executive summary). Rewrite plainly in concrete technical terms.
[PASS] pr-verification: Verification evidence mentioned in PR description.

Result: BLOCKED (fix FAIL items before pushing) | PASS=9 WARN=0 FAIL=4

# After removing dbg!(), rewriting the title/body plainly, and linking the issue:
$ contributoor preflight --title "fix(parser): reject whitespace-only input" --body-file PR_DRAFT.md
=== CONTRIBUTOOR PREFLIGHT ===
Base: main | Contract: defaults

[PASS] git-branch: On topic branch `fix/empty-path`.
[PASS] git-clean: Working tree is clean.
[PASS] git-rebase: 1 clean non-merge commit(s) ahead of `main`.
[PASS] diff-scope: Focused diff: +1/-1 across 1 file(s).
[PASS] diff-debug-artifacts: No stray debug prints or conflict markers in diff.
[PASS] diff-secrets: No high-confidence secrets or private keys in diff.
[PASS] diff-local-paths: No leaked local filesystem paths in diff.
[PASS] pr-title-format: Conventional PR title valid: `fix(parser): reject whitespace-only input`.
[PASS] pr-placeholders: No template placeholders or leftover HTML comments.
[PASS] pr-linked-issue: Closing issue reference found (`Fixes #N` / `Closes #N`).
[PASS] pr-brevity: Concise PR description (26 words).
[PASS] anti-slop-prose: Prose is direct and free of common AI-slop phrasing.
[PASS] pr-verification: Verification evidence mentioned in PR description.

Result: READY | PASS=13 WARN=0 FAIL=0
```

## Maintainer Contract (`.github/contributoor.toml`)

Repositories can commit `.github/contributoor.toml` (or `.contributoor.toml`) to declare PR conventions explicitly. `contributoor preflight` loads it automatically (from the PR's base branch when auditing via `--pr`), and `contributoor rules <target> --format toml` generates a starter file from empirical repo history. Editor validation and autocomplete are provided via [schemas/contributoor.contract.schema.json](schemas/contributoor.contract.schema.json).

```toml
#:schema https://raw.githubusercontent.com/Fibrated/contributoor/main/schemas/contributoor.contract.schema.json
schema = "contributoor.contract/1"

[pr]
base_branch = "main"
conventional_titles = true
single_scope = true
require_linked_issue = false
require_dco = false
check_commits = true
max_lines = 400
max_files = 12
max_body_words = 300
allow_changesets = false
recurring_headings = ["Problem", "Fix", "Verification"]

[guardrails]
scripts = ["scripts/guardrails.sh", "scripts/guardrails.ps1"]
forbid_terms = []
ignore_diff_paths = ["tests/**"]

# Optional per-check severity overrides ("off", "warn", or "fail"):
[rules]
# diff-lockfile-churn = "off"
# pr-verification = "fail"
```

## Exit Codes, Schemas & Environment

- **Exit codes:** `0` pass, `1` preflight/doctor check failure (or warning under `--strict`), `2` usage or runtime error.
- **Structured outputs:** JSON outputs include `"schema": "contributoor.<cmd>/1"`. `preflight` also supports `--format sarif` (SARIF 2.1.0) and `--format github` (workflow annotations).
- **Environment variables:**
  - `CONTRIBUTOOR_TRANSPORT` — `auto`, `gh`, or `http`
  - `CONTRIBUTOOR_CACHE_DIR` — override TTL/ETag cache directory
  - `CONTRIBUTOOR_CONFIG_DIR` — override user `targets.toml` directory
  - `CONTRIBUTOOR_STATE_DIR` — override local `ledger.json` directory
  - `GITHUB_TOKEN` / `GH_TOKEN` — read-only token used by `--transport http`

## Security & Contributing

- See [SECURITY.md](SECURITY.md) for the read-only invariant, opt-in guardrails boundary, sanitization guarantees, release verification, and vulnerability reporting.
- See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
