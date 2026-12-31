# Contributor & Agent Guidelines

- **Read-only GitHub invariant:** Never add mutating GitHub API verbs, GraphQL mutations/subscriptions, fork/push/PR creation, or external write calls. Enforce this at `GitHubTransport`.
- **Safe, lean Rust:** Keep `#![forbid(unsafe_code)]`, blocking `ureq` + `rustls` (no `tokio`, no OpenSSL), and minimal dependencies. Never invoke `cmd /c` or `sh -c`; spawn `git`, `gh`, and opt-in guardrail scripts directly with explicit argv and `--` before user refs or paths.
- **Zero AI features:** Pure deterministic logic only; no LLM clients or model wrappers.
- **Code is the spec:** Do not add architecture/spec/decision docs or benchmark harnesses to the repository. Comment only non-obvious invariants or trade-offs where the code lives.
- **High-signal tests only:** Write tests strictly for security invariants, critical end-to-end CLI paths against real temporary git repos and a loopback stub HTTP server, and real bugs (failing test first). No golden/snapshot files, no private-internal unit test bloat, no sleeps, and no live network calls in tests.
- **Verification before commit:** Run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, and `scripts/guardrails.sh` or `scripts/guardrails.ps1`.
- **PR conventions:** Single-scope conventional titles (`fix(preflight): ...`), concise PR descriptions (~60-200 words), no `.changeset/` files, and run `contributoor preflight` before pushing.
