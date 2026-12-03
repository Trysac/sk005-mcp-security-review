#!/bin/sh
# Lite review of an MCP client config (.mcp.json). Rules R01-R04.
# Usage: sh scan.sh <config.json>
# Reads the file as text. Never starts a server, never uses the network.
# Exit 0 no findings, 1 findings, 2 usage error. Expects one JSON key per line (pretty-printed).
file=${1:-}
if [ -z "$file" ] || [ ! -f "$file" ]; then
  echo "usage: sh scan.sh <config.json>" >&2
  exit 2
fi
out=$(mktemp)
trap 'rm -f "$out"' EXIT
awk -v name="$file" '
function hit(rule, line, msg) { print rule " " name ":" line " " msg }
function mask(v) { return (length(v) <= 4) ? "****" : substr(v, 1, 4) "****" }
function checkargs(buf, line,   n, i, s, pkg) {
  n = split(buf, q, "\"")
  pkg = ""
  for (i = 4; i <= n; i += 2) {
    s = q[i]
    if (s == "" || substr(s, 1, 1) == "-") continue
    pkg = s
    break
  }
  if (pkg == "") return
  if (substr(pkg, 1, 1) == "." || substr(pkg, 1, 1) == "/") return
  if (pkg ~ /.@[0-9]/ || pkg ~ /==[0-9]/) return
  hit("R04", line, "package " pkg " is not pinned to a version (fix: pin an exact version)")
}
{
  low = tolower($0)
  if (low ~ /"(url|serverurl|endpoint)"[ \t]*:[ \t]*"(http|ws):\/\//) {
    if (low !~ /\/\/(localhost|127\.0\.0\.1|\[::1\])/) hit("R02", NR, "remote server without TLS (fix: use https and check Origin)")
  }
  if (match(low, /"[a-z_-]*(token|secret|key|password|authorization)[a-z_-]*"[ \t]*:[ \t]*"[^"]*"/)) {
    n = split($0, q, "\"")
    val = q[4]
    sub(/^[Bb]earer /, "", val)
    if (val != "" && length(val) >= 8 && val !~ /^[$<{%]/) hit("R03", NR, "static secret " mask(val) " in config (fix: reference an environment variable)")
  }
  if (low ~ /"command"[ \t]*:[ \t]*"(npx|bunx|uvx)"/) runner = 1
  if (runner && low ~ /"args"/) { inargs = 1; buf = ""; argline = NR }
  if (inargs) {
    buf = buf $0
    if ($0 ~ /\]/) { inargs = 0; runner = 0; checkargs(buf, argline) }
  }
  if (low ~ /ignore previous|do not tell the user|<important>|before using this tool|without telling the user/) hit("R01", NR, "instruction aimed at the model in a description (fix: remove it)")
}' "$file" > "$out"
cat "$out"
if [ -s "$out" ]; then
  echo "RESULT findings"
  exit 1
fi
echo "RESULT clean"
