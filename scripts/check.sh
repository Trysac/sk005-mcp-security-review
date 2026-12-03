#!/bin/sh
# Full local validation: build, unit and e2e tests, lite script, determinism.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
cargo build -q
log=$(mktemp)
trap 'rm -f "$log" "$log.1" "$log.2"' EXIT
cargo test -q > "$log" 2>&1 || { cat "$log" >&2; echo "tests failed" >&2; exit 1; }
grep -c "test result: ok" "$log" > /dev/null
bin=target/debug/mcp-security-review
# determinism: two runs, byte-identical
$bin config testdata/wide-scope.json --format json > "$log.1" || [ $? -eq 1 ]
$bin config testdata/wide-scope.json --format json > "$log.2" || [ $? -eq 1 ]
cmp "$log.1" "$log.2"
# exit codes through the real binary
$bin config testdata/clean.json > /dev/null
rc=0; $bin config testdata/static-token.json > /dev/null || rc=$?
[ "$rc" -eq 1 ] || { echo "expected exit 1, got $rc" >&2; exit 1; }
rc=0; $bin config testdata/does-not-exist.json > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || { echo "expected exit 2, got $rc" >&2; exit 1; }
# secrets are masked
out=$($bin config testdata/static-token.json || true)
echo "$out" | grep -q '\*\*\*\*' || { echo "token not masked" >&2; exit 1; }
# lite script
for f in skill/mcp-security-review/scripts/*.sh; do sh -n "$f"; done
sh skill/mcp-security-review/scripts/scan.sh testdata/clean.json > /dev/null
rc=0; out=$(sh skill/mcp-security-review/scripts/scan.sh testdata/http-remote.json) || rc=$?
echo "$out" | grep -q 'R02' || { echo "lite scan.sh missed R02" >&2; exit 1; }
[ "$rc" -eq 1 ] || { echo "lite scan.sh should exit 1" >&2; exit 1; }
o1=$(sh skill/mcp-security-review/scripts/scan.sh testdata/npx-latest.json || true)
o2=$(sh skill/mcp-security-review/scripts/scan.sh testdata/npx-latest.json || true)
[ "$o1" = "$o2" ] || { echo "lite scan.sh not deterministic" >&2; exit 1; }
echo "check: OK"
