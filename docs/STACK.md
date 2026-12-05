# Stack

## Used

| Tool | Why |
|---|---|
| Rust (edition 2021), standard library only | One toolchain for build, test and format; no supply chain. |
| rustfmt + clippy | The canonical formatter and linter, warnings as errors. |
| semgrep | Factory security rules in the gate. |
| cargo-llvm-cov | Line coverage with a hard 80 % floor. |
| cargo-audit + osv-scanner | Advisory checks on the lockfile. |
| gitleaks | Secret scanning locally and in CI. |
| GitHub Actions | Thin CI wrapper over the local gate program. |

## Discarded

| Tool | Why not |
|---|---|
| clap / serde | Small, fixed CLI and output; hand-written parsing keeps the crate dependency-free. |
| Makefile / shell scripts for gates | Not portable to Windows; the gates are a Rust program. |
