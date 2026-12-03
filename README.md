# sk005-mcp-security-review

Review an MCP setup before you trust it. Three modes: a client config (`.mcp.json`), a tool definition list, and server source code. Finds tool poisoning, remote servers without TLS, static tokens, unpinned packages, SSRF, broad scopes, confused deputy and tool name shadowing. Every finding has evidence and a concrete fix. Deterministic, offline, no dependencies (Rust, std only).

It reads files as text. It never starts a server, never reads environment variables and never uses the network. Secrets are masked to 4 characters plus `****`.

## Install

```
cargo build --release    # Rust stable, no crates
```

Lite skill without compiling: copy `skill/mcp-security-review/` into your skills folder and run `sh scripts/scan.sh <config.json>` (rules R01 to R04).

## Usage

```
mcp-security-review config <file|dir> [--format json|md] [--fail-on high]
mcp-security-review tools  <file|dir> [--format json|md] [--fail-on high]
mcp-security-review code   <dir>      [--format json|md] [--fail-on high]
mcp-security-review --version | --help
```

Example output:

```
# MCP security review

- SK005-R03 [high] .mcp.json:7: static secret tk_l**** in config
  Fix: reference an environment variable instead of writing the value.
```

`config` reads the client config, `tools` reads tool definitions, `code` reads server source. Giving a tools file to `config` is an error, not a clean result.

## Rules

R01 hidden instructions in tool descriptions, R02 remote HTTP without TLS or Origin check, R03 static token, R04 unpinned npx or uvx, R05 tool that accepts an arbitrary URL, R06 broad scopes, R07 confused deputy, R08 same tool name on two servers. Details in [docs/rules.md](docs/rules.md).

## Exit codes

0 no finding at or above `--fail-on` (default low), 1 findings, 2 usage or input error.

## More

- [docs/usage.md](docs/usage.md) CLI reference, JSON schema, related repositories
- [docs/rules.md](docs/rules.md) rules with examples
- [docs/process-log.md](docs/process-log.md) how this was built
- [skill/](skill/mcp-security-review/) the free lite skill

MIT licensed. A clean result is not proof of safety.
