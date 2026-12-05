# Security and threat model

## Threat model

`mcp-security-review` reads files that may come from untrusted repositories or pipelines.

## Guarantees

1. Input files are parsed as text; their content is never executed.
2. No network access and no process execution: the crate uses only the standard library.
3. Secrets found in input are masked before they reach any output.
4. clippy, semgrep, gitleaks, cargo-audit and osv-scanner run in the gate on every change.
