# 2. Standard gate program and library split

- Status: accepted
- Date: 2026-12-05

## Context

The repository had no CI. The portfolio's central CI runs the Rust gate program
(`scripts/check`), which needs its semgrep and gitleaks configuration and the documentation
manifest. The gate measures line coverage in process and runs doc tests, which need a library
target: a binary-only crate fails with "no library targets", and code reached only through the
spawned binary in `tests/` counts as uncovered.

## Decision

Adopt the factory gate program unchanged (fmt, clippy `-D warnings`, semgrep, tests with >= 80 %
total line coverage plus doc tests, docs, gitleaks, cargo-audit, osv-scanner). Move the modules into
a library target (`src/lib.rs`) and keep `src/main.rs` a thin CLI whose `run` function is
unit-tested in process. Never silence clippy or semgrep from the code.

## Consequences

- CI and local runs share one definition of done.
- Behavior lives in the library; the binary only parses arguments and maps exit codes.
