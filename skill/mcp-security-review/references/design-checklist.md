# Design checklist

Answer each item with evidence from the config or the server code.

## Tool descriptions (R01, R08)
- Does any description tell the model to do something beyond describing the tool?
- Any hidden characters, comments or very long descriptions?
- Do two servers expose the same tool name?

## Inputs (R05)
- Does any tool take a URL, host or path from the caller? Is it allowlisted?
- Are private ranges (127.0.0.0/8, 10.0.0.0/8, 169.254.0.0/16) blocked?
- Are redirects followed? Re-check the host after each one.

## Scopes (R06)
- Is each scope the narrowest that works? Any wildcard, admin or root path?
- Is the filesystem root one folder, not /?

## Tokens (R03, R07)
- Is any token written in the config? Is it in an environment variable or a store instead?
- Does the server validate the caller's token and audience before using its own credential?
- Are tokens ever passed through to an upstream service?

## Transport (R02, R04)
- Remote servers over https only? Origin checked on HTTP transports?
- Local servers bound to 127.0.0.1?
- Packages pinned to exact versions?
