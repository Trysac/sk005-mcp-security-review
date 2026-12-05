# Project record

## Objective

Review an MCP setup before you trust it. Three modes: a client config (`.mcp.json`), a tool definition list, and server source code. Finds tool poisoning, remote servers without TLS, static tokens, unpinned packages, SSRF, broad scopes, confused deputy and tool name shadowing. Every finding has evidence and a concrete fix. Deterministic, offline, no dependencies (Rust, std only).

## Scope

- In scope: the commands documented in [README.md](../README.md) and [usage.md](usage.md), tested.
- Out of scope: anything that needs dependencies, network or code execution without an accepted ADR.

## Timeline

| Date | Event |
|---|---|
| 2026 | Repository created as a skill utility. |
| 2026-12-05 | Standard gate program, library split and central CI added (ADR 0002). |

## Effort metrics

Measured values only; a value that has not been measured stays "pending measurement".

| Metric | Value |
|---|---|
| Tokens (input / output) | pending measurement |
| Hours (human) | pending measurement |
| Cost (USD) | pending measurement |
