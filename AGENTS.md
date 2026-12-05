# AGENTS.md

Instructions for coding agents (and humans) working on `mcp-security-review`.

## Commands

| Task | Command |
|---|---|
| Run every gate (must pass before a PR) | `cargo run --locked --manifest-path scripts/check/Cargo.toml` |
| Tests only | `cargo test --locked` |
| Format | `cargo fmt --all` |
| Lint | `cargo clippy --locked --all-targets --all-features -- -D warnings` |

The gate sequence is: `cargo fmt --check`, clippy with warnings as errors, semgrep, tests under
cargo-llvm-cov with total line coverage >= 80 % plus doc tests, the documentation manifest
(`docs-manifest.json`), gitleaks, cargo-audit and osv-scanner. It stops at the first failure.

## Folder map

| Path | Content |
|---|---|
| `src/json.rs` | Minimal JSON parser that remembers the line of every value. |
| `src/lib.rs` | Library root; declares the modules below so they are unit-tested and documented. |
| `src/main.rs` | Thin `mcp-security-review` binary: parses arguments, calls the library and maps results to exit codes. |
| `src/rules.rs` | Static rules SK005-R01..R08. Everything here reads text; nothing is executed. |
| `tests/` | End-to-end tests that run the built binary over `testdata/` fixtures. |
| `testdata/` | Fixtures for unit and end-to-end tests. |
| `skill/` | Agent skill (`SKILL.md` and helper scripts) that wraps the CLI. |
| `scripts/check/` | The single definition of the quality gates. |
| `docs/` | Architecture, decisions (ADRs), testing, security, project record, stack, usage, rules. |
| `fabrica.json` | Install and check commands used by the factory and CI. |
| `docs-manifest.json` | Documentation files the docs gate requires. |

## Conventions

- Rust edition 2021, formatted with rustfmt, clean under clippy `-D warnings` and semgrep.
- No crates unless an ADR in `docs/decisions/` justifies a dependency.
- Behavior lives in the library (`src/lib.rs` and its modules); `src/main.rs` stays a thin CLI.
- Write the failing test first; rule changes need a positive and a negative fixture.
- Every behavior change updates `README.md`, `CHANGELOG.md` (Unreleased) and, if it is a design
  choice, a new ADR.
- Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`).

## Limits

- Never push to `main`; work on a branch and open a pull request.
- Do NOT edit `.github/`, `fabrica.json`, `docs-manifest.json`, `scripts/` or `Cargo.lock` by
  hand. They are the quality contract; changes to them are made by a human.
- Never lower the coverage threshold, add `#[allow]` to silence clippy, or skip a test to pass a gate.
- Never commit secrets, tokens or `.env` files; gitleaks blocks them.
