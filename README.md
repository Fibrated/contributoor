# contributoor

[![CI](https://github.com/Fibrated/contributoor/actions/workflows/ci.yml/badge.svg)](https://github.com/Fibrated/contributoor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Fibrated/contributoor)](https://github.com/Fibrated/contributoor/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](Cargo.toml)

A fast, auditable, strictly read-only open-source contribution CLI written in Rust.

Small open-source teams spend more time closing noisy drive-by pull requests than merging real fixes. `contributoor` flips that workflow: measure which repositories actively merge external fixes, rank open issues with zero competing PRs, synthesize a repository's written and unwritten PR rules from real docs and merged PRs, generate Trojan-Source-sanitized briefs, and run a deterministic local preflight gate before pushing.

- **Read-only by construction:** never forks, pushes, comments, opens PRs, or runs GraphQL mutations/subscriptions. Enforced at the `GitHubTransport` boundary (`get_json` and lexically validated read-only `graphql_query` only).
- **Lean, auditable Rust:** `#![forbid(unsafe_code)]`, 10 direct dependencies, pure-Rust `rustls` TLS (zero `tokio`, zero OpenSSL, zero AI/LLM wrappers), single ~4.6 MiB native binary.
- **Zero-flag local preflight:** works from any subdirectory or git worktree, auto-detects upstream base refs and `.github/contributoor.toml`, catches secrets, leaked local paths, stray debug prints, and AI-slop PR prose, and emits terminal tables, Markdown, versioned JSON, SARIF 2.1.0, or GitHub Actions annotations.
- **Opt-in script execution & sanitization:** repo guardrail scripts never run unless `--run-guardrails` is explicitly passed (with path confinement and timeout). External GitHub text in `brief` is stripped of Trojan-Source bidi/invisible controls and wrapped in untrusted-content fences.

## Install

### Prebuilt binaries

Download archives and `SHA256SUMS` from [GitHub Releases](https://github.com/Fibrated/contributoor/releases/latest) (Linux, macOS, Windows on `x86_64` and `aarch64`), or install via [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall):

```sh
cargo binstall contributoor
```

### From Git or source (Rust 1.85+)

```sh
cargo install --git https://github.com/Fibrated/contributoor --locked
```

Or from a local checkout:

```sh
cargo install --locked --path .
```

## Commands

All target-taking commands accept `owner/repo`, `owner/repo#123`, or full GitHub URLs. GitHub queries automatically use an authenticated `gh` CLI or fall back to pure-Rust HTTP (`GITHUB_TOKEN` / `GH_TOKEN`) with local TTL + ETag caching (`--transport auto|gh|http`, `--no-cache`, `--cache-ttl`).

| Command | Purpose |
|---|---|
| `contributoor targets` | List bundled presets (`small-teams`, `rust`, `python`, `typescript`) or user `targets.toml` |
| `contributoor health [TARGET ...]` | Parallel receptiveness scoring (`0-100`, `PRIME\|GOOD\|SELECTIVE\|HARD`) with `--explain` |
| `contributoor scout [TARGET ...]` | Parallel ranking of open issues with zero competing PRs and neutral `--platform` matching |
| `contributoor rules <target>` | Synthesize a repo's empirical PR contract from docs, workflows, and the last 25 merged PRs |
| `contributoor brief <target>` | Write sanitized `BRIEF.md`, tailored `PR_DRAFT.md`, and `contract.json` into `.contributoor/` |
| `contributoor preflight` | Run deterministic git hygiene, diff safety, secret/path leak, and anti-slop PR checks |
| `contributoor ledger` | Track local contributions (`add`, `list`, `update`, `stats`) in the platform state directory |
| `contributoor init` | Bootstrap user `targets.toml` or repository `.github/contributoor.toml` (`--contract`) |
| `contributoor skill print` | Output an optional standalone pro-OSS contribution `SKILL.md` |

## Usage Examples

```sh
# List bundled presets or filter user targets
contributoor targets --preset rust

# Score repository receptiveness in parallel with per-factor breakdown
contributoor health astral-sh/ruff sharkdp/fd --explain

# Rank open issues with zero competing PRs
contributoor scout --preset small-teams --platform auto --explain

# Synthesize a repo's empirical PR contract as text, JSON, or .github/contributoor.toml
contributoor rules astral-sh/ruff --format toml

# Write sanitized BRIEF.md, PR_DRAFT.md, and contract.json into .contributoor/
contributoor brief owner/repo#123

# Run local PR preflight gate (works zero-flag from any subdirectory or git worktree)
contributoor preflight
contributoor preflight --title "fix(cli): quote windows paths" --body-file PR_DRAFT.md --strict

# Track contributions locally
contributoor ledger add owner/repo#123 "Quote windows paths" --stage reproduced
contributoor ledger list

# Bootstrap user targets.toml or repo .github/contributoor.toml
contributoor init
contributoor init --contract

# Print standalone pro-OSS SKILL.md
contributoor skill print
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

Repositories can commit `.github/contributoor.toml` (or `.contributoor.toml`) to declare PR conventions explicitly. `contributoor preflight` loads it automatically, and `contributoor rules <target> --format toml` generates a starter file from empirical repo history.

```toml
schema = "contributoor.contract/1"

[pr]
base_branch = "main"
conventional_titles = true
single_scope = true
require_linked_issue = false
max_lines = 400
max_files = 12
max_body_words = 300
allow_changesets = false
recurring_headings = ["Problem", "Fix", "Verification"]

[guardrails]
scripts = ["scripts/guardrails.sh", "scripts/guardrails.ps1"]
forbid_terms = []
ignore_diff_paths = ["tests/**"]
```

### Use in GitHub Actions

```yaml
- name: Run contributoor preflight
  if: github.event_name == 'pull_request' && !endsWith(github.event.pull_request.user.login, '[bot]')
  env:
    PR_TITLE: ${{ github.event.pull_request.title }}
    PR_BODY: ${{ github.event.pull_request.body }}
    PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
    BASE_REF: origin/${{ github.base_ref }}
  run: |
    git checkout --detach "$PR_HEAD_SHA"
    printf '%s' "$PR_BODY" | contributoor preflight \
      --base "$BASE_REF" \
      --allow-detached \
      --title="$PR_TITLE" \
      --body-file - \
      --format github
```

## Exit Codes, Schemas & Environment

- **Exit codes:** `0` pass, `1` preflight failure (or warning under `--strict`), `2` usage or runtime error.
- **Structured outputs:** JSON outputs include `"schema": "contributoor.<cmd>/1"`. `preflight` also supports `--format sarif` (SARIF 2.1.0) and `--format github` (workflow annotations).
- **Environment variables:**
  - `CONTRIBUTOOR_TRANSPORT` — `auto`, `gh`, or `http`
  - `CONTRIBUTOOR_CACHE_DIR` — override TTL/ETag cache directory
  - `CONTRIBUTOOR_CONFIG_DIR` — override user `targets.toml` directory
  - `CONTRIBUTOOR_STATE_DIR` — override local `ledger.json` directory
  - `GITHUB_TOKEN` / `GH_TOKEN` — read-only token used by `--transport http`

## Security & Contributing

- See [SECURITY.md](SECURITY.md) for the read-only invariant, opt-in guardrails boundary, sanitization guarantees, and vulnerability reporting.
- See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
