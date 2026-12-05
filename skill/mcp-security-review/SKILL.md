---
name: mcp-security-review
description: "Review an MCP server's design and a client's .mcp.json for tool poisoning, confused deputy, SSRF, excessive scopes, token handling and unsafe origins. Produces findings with evidence and fixes. Use when building or adding an MCP server or reviewing a .mcp.json config."
metadata:
  version: "1.0.0"
---

# MCP Security Review

Review an MCP setup before you trust it: the client config and the server design.

## When to use

- "Is this MCP server safe to add to my config?"
- "Review my .mcp.json."
- Before wiring a third-party MCP server into an agent.

## When NOT to use

- Claude Code permission rules in `settings.json`: use agent-config-audit; this scan reads MCP client config only.
- Auditing the server's source code for injection, SSRF or dependency vulnerabilities: use a code review or SAST tool; this review covers config and design.
- Minified or single-line JSON: the script expects one key per line, so pretty-print the file first or the line evidence will be wrong.
- Live behaviour testing (what the server actually returns or calls): never start the server from this skill; test it in a sandbox with its own harness.
- Third-party skills that ship an MCP config alongside scripts: run skill-supply-guard on the whole folder first.

## Flow

1. Get the config on disk. Never start the server to test it.
2. Run `sh scripts/scan.sh <config.json>` (pretty-printed JSON, one key per line).
3. Read each finding with its line. Open the line and judge it in context.
4. Walk `references/design-checklist.md` for what a config scan cannot see: tool descriptions, URL parameters, scopes, token passthrough, origin checks.
5. Report each finding with evidence and a concrete fix. Mask secrets to 4 characters plus `****`.

## Output

```
R03 .mcp.json:7 static secret tk_l**** in config (fix: reference an environment variable)
RESULT findings
```

Exit 0 means clean, 1 findings, 2 bad input.

## What the lite script checks

R01 instructions aimed at the model, R02 remote server over plain http or ws, R03 static token in config, R04 npx, bunx or uvx package not pinned to a version.

## Limits

Pattern matching can miss novel tricks and flag harmless text. A clean result is not proof of safety. R05 to R08 (SSRF, scopes, confused deputy, name shadowing) need the checklist or the full tool. See `references/rules.md`.
