# Architecture

## Overview

`mcp-security-review` (`sk005`) is a zero-dependency Rust command-line tool (binary `mcp-security-review`). Review an MCP setup before you trust it. Three modes: a client config (`.mcp.json`), a tool definition list, and server source code. Finds tool poisoning, remote servers without TLS, static tokens, unpinned packages, SSRF, broad scopes, confused deputy and tool name shadowing. Every finding has evidence and a concrete fix. Deterministic, offline, no dependencies (Rust, std only).

## Components

| Path | Role |
|---|---|
| `src/json.rs` | Minimal JSON parser that remembers the line of every value. |
| `src/lib.rs` | Library root; declares the modules below so they are unit-tested and documented. |
| `src/main.rs` | Thin `mcp-security-review` binary: parses arguments, calls the library and maps results to exit codes. |
| `src/rules.rs` | Static rules SK005-R01..R08. Everything here reads text; nothing is executed. |
| `tests/` | End-to-end tests that run the built binary over `testdata/` fixtures. |
| `testdata/` | Fixtures for unit and end-to-end tests. |
| `skill/` | Agent skill (`SKILL.md` and helper scripts) that wraps the CLI. |

The binary is a thin layer over the library crate, so every rule is unit-tested in process and the
end-to-end tests only check the command-line contract. Rules are identified as `SK005-Rnn`;
[rules.md](rules.md) lists them and [usage.md](usage.md) shows the commands, flags and exit codes.
