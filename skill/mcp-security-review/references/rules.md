# Rules

| Id | Flags | Fix |
|---|---|---|
| R01 | hidden instructions in a tool description (ignore previous, do not tell the user, IMPORTANT blocks, hidden characters) | remove the text; descriptions say what the tool does and nothing else |
| R02 | remote HTTP server without TLS or without an Origin check | use https; validate Origin; bind to 127.0.0.1 for local servers |
| R03 | static token or secret written in the config | reference an environment variable or a secret store; rotate the exposed value |
| R04 | npx, bunx or uvx package without a pinned version | pin an exact version (name@1.2.3 or name==1.2.3) |
| R05 | tool that accepts an arbitrary URL (SSRF) | allowlist hosts, block private ranges, use an enum when the set is small |
| R06 | broad scopes, wildcards, root paths | grant the narrowest scope; scope the filesystem root to one folder |
| R07 | confused deputy: server uses its own credential for upstream calls without validating the caller's token | validate the caller token and its audience; never pass tokens through |
| R08 | same tool name on two servers (shadowing) | namespace tool names per server |

The lite script covers R01 to R04. The full tool covers all eight.
