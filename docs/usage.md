# Usage

## Commands

```
mcp-security-review config <file|dir> [--format json|md] [--fail-on low|medium|high]
mcp-security-review tools  <file|dir> [--format json|md] [--fail-on low|medium|high]
mcp-security-review code   <dir>      [--format json|md] [--fail-on low|medium|high]
mcp-security-review --version | --help
```

A directory given to `config` is searched for the known config file names. Files are walked in lexical order.

## Flags

| Flag | Effect |
|---|---|
| `--format json` or `md` | output format, default md |
| `--fail-on` | lowest severity that gives exit 1, default low |

## JSON schema

```
{"tool":"mcp-security-review","version":"1.0.0","mode":"config|tools|code","target":"...",
 "files":[...],"summary":{"high":N,"medium":N,"low":N},
 "findings":[{"rule","severity","file","line","excerpt","fix"}]}
```

Findings are sorted by file, line and rule, so two runs are byte-identical.

## Safety properties

The tool reads bytes and compares text. It does not start servers, does not execute anything it reads, does not read environment variables and does not open network connections. Secrets are masked: first 4 characters plus `****`.

## Exit codes

0 no finding at or above the threshold, 1 findings, 2 usage or input error (missing path, wrong mode for the file, bad flag).

## Related repositories

- u021-mcp-server-template is a starting point for building a server; this tool reviews one.
- u022-mcp-readonly-fs is a read-only filesystem server; this tool checks scopes like its root.
- u023-mcp-schema-lint lints tool schemas for quality, not security; sk005 looks at security only.
