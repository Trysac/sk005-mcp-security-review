# Process log

## Time

- Start: 2026-12-03T01:30:41Z
- End: 2026-12-03T01:37:23Z
- Total: 7 minutes

## Tokens

Builder agent total: 96,556 tokens and 142 tool calls across 3 repos (sk002, sk005, sk020), about 32,200 tokens per repo. The orchestrator measured this from the agent usage report; per-repo values are an even split, not separate measurements.

## Errors, causes and fixes

| step | error | cause | fix |
|---|---|---|---|
| calibration | config mode run on a tools file returned no findings and exit 0 | a tools file has no mcpServers object, so the config walker found nothing and reported clean | config now fails with exit 2 and a message that points to the tools command; e2e test modes_are_distinct covers it |

No other failures: the engine, CLI and tests compiled and passed on the first run.

## Decisions

- Rule ids print as SK005-Rnn; the lite and pro scripts print the short Rnn.
- Three modes (config, tools, code) with separate rule sets, so a wrong input type is an error, not a clean result.
- --fail-on sets the lowest severity that gives exit 1; default low.
- JSON is parsed by a small hand-written parser that keeps the line of every value, so findings carry real line numbers.
- Secrets are masked to 4 characters plus `****` everywhere, including JSON output.
- A localhost URL is never an R02 finding.
- The lite script covers R01 to R04 on a pretty-printed config; R05 to R08 are in the manual checklist. The pro script covers all eight across the three layers.
- Pro fixtures live in tests/fixtures and are not named like live client configs.

## Verification

- `sh scripts/check.sh`: build, 16 unit and 15 e2e tests, byte-identical double run, binary exit codes 0/1/2, token masking, lite script syntax, rules and determinism: check OK.
- Pro: `sh tests/run-tests.sh` in sk-agensi-packs/sk005/mcp-security-review: 15 of 15 cases ok.
