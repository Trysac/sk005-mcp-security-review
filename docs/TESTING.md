# Testing

- Run `cargo run --locked --manifest-path scripts/check/Cargo.toml`; it runs the tests under cargo-llvm-cov, fails below 80 % total line coverage, then
  runs the doc tests.
- Unit tests live next to the code (`#[cfg(test)] mod tests`), including in-process tests of the
  CLI in `src/main.rs`; end-to-end tests in `tests/` run the built binary.
- Tests use only fixtures under `testdata/` or files written to the system temp directory; there is
  no network, no clock dependency and no live model call, so results are deterministic.
- A new rule needs a fixture that triggers it and one that does not, plus an exit-code assertion.
- Test fixtures must not contain literal secret shapes (for example an AWS access key); build them at
  runtime so semgrep's hard-coded-secret rule stays meaningful.
