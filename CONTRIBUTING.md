# Contributing to contributoor

Bug fixes, platform parity improvements, detector accuracy fixes, and security hardening are welcome. For new commands or behavioral changes, open an issue first to align on scope before writing code.

## Non-Negotiable Invariants

1. **Strictly read-only against GitHub.** Never add mutating HTTP verbs, GraphQL mutations/subscriptions, fork/push/comment/PR-creation commands, or auto-executing repo scripts.
2. **Safe, minimal Rust.** Keep `#![forbid(unsafe_code)]`, blocking `ureq` + `rustls` (no `tokio`, no OpenSSL), and direct `std::process::Command` calls with explicit argv and `--` separators (no `cmd /c` or `sh -c`).
3. **Pure deterministic logic.** Zero LLM calls, model wrappers, or AI summarizers.
4. **High-signal tests only.** Add tests for security invariants, end-to-end CLI behavior against temporary git checkouts and the loopback HTTP stub server, and real bug regressions (failing test first). Do not add snapshot/golden files, sleeps, or live network calls in tests.

## Local Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
bash scripts/guardrails.sh        # or: pwsh -NoProfile -File scripts/guardrails.ps1
```

## Opening a Pull Request

1. Branch off `main` on a dedicated topic branch and keep history linear (rebase rather than merging `main`).
2. Use a single-scope conventional PR title, e.g. `fix(preflight): handle quoted git paths`.
3. Write a concise PR description (~60-200 words) covering **Problem**, **Fix**, and **Verification** with exact commands run.
4. Run `contributoor preflight` on your branch before pushing.
