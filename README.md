# gitleaks-guard: stop secrets leaking through Claude Code

gitleaks-guard is an open source Claude Code plugin that keeps API keys, tokens and passwords out of your sessions. It uses [gitleaks](https://github.com/gitleaks/gitleaks) hooks to scan prompts, tool input and tool output, blocks or redacts secrets, and guards credential files such as `.env` and `*.pem`. Everything runs locally, with no network calls or telemetry.

The plugin writes no log. MIT licensed.

## Why use it

Secrets pasted into prompts or printed by tools reach the model and can end up in session transcripts. gitleaks-guard checks each prompt, tool call and tool result before that happens.

## Requirements

- Claude Code 2.1.295 or later (the `onFailure` hook setting is needed so a crashed guard blocks instead of allowing).
- gitleaks 8.x, on `PATH` or set through `gitleaks_path`.
- Python 3.9 or later (`python3` on `PATH`).

## Install

Quickstart:

1. `/plugin marketplace add devkindhq/gitleaks-guard`
2. `/plugin install gitleaks-guard@devkindhq`
3. Done. The hooks are active with the defaults below.

From the marketplace:

```
/plugin marketplace add devkindhq/gitleaks-guard
/plugin install gitleaks-guard@devkindhq
```

From a local checkout, for one session:

```
claude --plugin-dir ~/Sites/gitleaks-guard
```

## What the Claude Code hooks do

All three hooks run `scripts/guard.py`.

| Hook | What it does |
| --- | --- |
| UserPromptSubmit | Scans the prompt. In `block` mode a prompt containing a secret is blocked and the original prompt is suppressed. In `warn` mode it is allowed with a warning. |
| PreToolUse (all tools) | Checks the paths in the tool input (`file_path`, `path`, `notebook_path`) against the protected paths, checks Bash commands for tokens matching them, and scans every string in the tool input for secrets. In `block` mode any hit denies the tool call. In `warn` mode it is allowed with a warning. |
| PostToolUse (all tools) | Scans the tool output. In `redact` mode, Bash-shaped output (`stdout` and `stderr` strings) is replaced with a notice, so the model never sees the secret. Other output shapes cannot be replaced, so they get a warning only. `warn` mode warns for every shape. A tool that already ran cannot be blocked. |

Findings report the rule id and line and column only, never the secret value.

The shipped gitleaks config (`config/gitleaks.toml`) extends the gitleaks default rules and adds a `connection-url-password` rule for credentials in URLs such as `scheme://user:password@host`.

## Settings

Set these in the plugin configuration. Unset values use the defaults below.

| Setting | Default | Meaning |
| --- | --- | --- |
| `prompt_mode` | `block` | Secret found in a prompt: `block`, `warn` or `off`. |
| `pretool_mode` | `block` | Secret or protected path in tool input: `block`, `warn` or `off`. |
| `posttool_mode` | `redact` | Secret in tool output: `redact`, `warn` or `off`. |
| `prompt_failure` | `closed` | If the scan itself fails on a prompt: `closed` (block) or `open` (allow with a warning). |
| `pretool_failure` | `closed` | If the scan itself fails before a tool runs: `closed` or `open`. |
| `posttool_failure` | `open` | If the scan itself fails on tool output: `closed` (withhold Bash-shaped output) or `open` (pass through with a warning). |
| `gitleaks_path` | empty (uses `gitleaks` on `PATH`) | Path to the gitleaks binary. |
| `config_file` | empty (uses the shipped config) | Path to your own gitleaks config. See below. |
| `enable_rules` | empty (all rules) | Rule ids to restrict scanning to. |
| `allow_regexes` | empty | Regular expressions for matches that are never reported. |
| `max_decode_depth` | `5` | Layers of encoding (base64, hex, percent) gitleaks decodes. |
| `scan_timeout_seconds` | `10` | Seconds to wait for one scan before treating it as a failure. |
| `max_input_megabytes` | `5` | Largest input scanned. Larger input is a scan failure of kind "oversize", governed by `oversize_failure`. |
| `oversize_failure` | `closed` | Behaviour for oversize input in every event, instead of the per-event failure setting: `closed` (block a prompt or tool call, withhold Bash-shaped output) or `open` (allow with a warning). With the default, Bash output over the size cap is withheld. |
| `protected_paths` | `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `~/.ssh/*`, `~/.aws/credentials`, `*.token`, `auth.json` | Globs of files tools may not touch. Matched against the full path and the file name. |
| `allowlist_paths` | `.env.example`, `.env.sample`, `.env.template` | Globs exempt from the protected paths guard. The allowlist wins. |

An invalid value for a mode, failure or number setting falls back to its default.

Claude Code passes list settings to hooks as one comma-joined string. The plugin splits on commas outside `{}`, `[]` and `()`.

### Scan behaviour

- `gitleaks:allow` comments in scanned text are not honoured (the guard passes `--ignore-gitleaks-allow`), so appending one cannot bypass a scan. Use `allow_regexes` or your own `config_file` allowlist to accept a known false positive.
- gitleaks runs from a neutral directory, so a `.gitleaksignore` file in your project is not loaded. Relative `config_file` and `gitleaks_path` values are resolved against the project directory first.
- Protected path globs match case-insensitively, because macOS and Windows file systems usually ignore case. `FOO.KEY` is therefore blocked too.
- If the scan fails, a protected-path hit still blocks the tool call whatever the failure setting is.

### Using your own config

`config_file` replaces the shipped config. The plugin does not add `useDefault`, so unless your file contains `[extend] useDefault = true` the gitleaks default rules are not loaded, and the shipped `connection-url-password` rule is not included either. `allow_regexes` entries are applied on top of whichever config is in use.

## Failure modes

A scan fails when gitleaks is missing, times out, exits abnormally, produces an unparsable report, or the input is over `max_input_megabytes`.

- Prompt and pre-tool default to **closed**. The prompt is blocked, or the tool call is denied. The message says why and never includes the input.
- Post-tool defaults to **open**. The output passes through with a visible warning that it was not scanned.
- `open` allows the input with a warning that it was not scanned.
- If the guard script itself crashes, the hooks declare `onFailure: "block"` for prompt and pre-tool (verified on Claude Code 2.1.332), and the script maps its own internal errors to the same failure settings. The post-tool hook has no `onFailure`.

## Limitations

- Blocking a prompt does not remove it everywhere. A blocked prompt can still appear in the session transcript and prompt history.
- Post-tool redaction changes only what the model sees. Claude Code telemetry keeps the original output.
- Regex and entropy detection will miss some secrets.
- The Bash path check is best effort. It is a string match on tokens, with these known gaps:
  - Tokens such as `--opt=.env` and `VAR=.env` are not matched.
  - The command is split on the operator characters `; | & < > ( )`, so a file name containing one of them is truncated.
  - `~otheruser/.ssh/key` is not matched by `~/.ssh/*`.
- The Bash path guard is advisory, not a shell parser. Variable and glob expansion (`cat $F`, `cat .e*`), `--opt=.env` and `VAR=.env` are not matched, and a path built at run time cannot be seen.
- Redaction only applies to Bash-shaped output (`stdout` and `stderr` strings). Other tool outputs only get a warning. `updatedToolOutput` for non-Bash tools was not verified, so redaction is not attempted there.
- Protected globs are matched against the raw path and a resolved path (joined with the event `cwd` when relative, normalised, symlinks followed), so a symlink to a protected file is caught. A relative path with no `cwd` in the event is matched raw only. Hard links and bind mounts are not detected. Bash tokens are also resolved against `cwd` and count only when that path exists. `file://` values are percent-decoded. A `glob` value is checked as a pattern against the protected names (braces expanded, casefolded); this is best effort, and wildcard-only globs such as `**/*` are not flagged.
- Path candidates are top-level `tool_input` strings under the keys `file_path`, `path`, `notebook_path`, `glob`, or any key whose name contains `path`, `file` or `uri` (a `file://` prefix is stripped). Paths nested deeper are scanned for secrets but not path-matched.
- `warn` mode also downgrades path-guard hits to warnings, not only secret findings.
- Only a secret that sits inside one string is detected as one. A secret split across separate `tool_input` strings is not. Reported positions are relative to the joined input, which is every string key and value in the tool input joined by newlines.
- With `posttool_failure=closed`, only Bash-shaped output is withheld. Other output shapes only get a warning. Any internal guard error on post-tool only warns.
- A JSON object with no `hook_event_name` takes the failure path. Allowing it needs both `prompt_failure` and `pretool_failure` set to `open`.
- There is no size cap on stdin before it is parsed as JSON. `max_input_megabytes` applies only to the text sent to gitleaks.
- A bare comma outside brackets inside an `allow_regexes` entry splits the entry, because Claude Code joins list settings with commas.
- The `MultiEdit` and `NotebookEdit` tool input shapes were not verified in a live session. Paths in `file_path` and `notebook_path` are covered, and every string in the input is scanned.
- This does not replace rotating a leaked secret. Treat any secret that was typed or printed as exposed.

## Comparison with GitGuardian ggshield

gitleaks-guard and GitGuardian's ggshield AI hook cover the same three Claude Code stages (prompt, pre-tool, post-tool). They differ in where scanning happens. Facts below come from the public ggshield docs and README (fetched 2026-11-29); GitGuardian's own figures are vendor claims. The eval method is in `evals/RESULTS.md`.

| | gitleaks-guard | ggshield AI hook |
|---|---|---|
| Where content is scanned | Locally, by the gitleaks binary | Through the GitGuardian API (the docs say it "uses our public API to scan files") |
| Account or API key | None | Required |
| Network use | None | Yes, for every scan |
| Detection rules | 222 gitleaks default rules, plus your own | GitGuardian states 500+ secret types (its own pages give conflicting counts) |
| Live-secret validity checks | No | Yes, per GitGuardian (vendor claim) |
| When the scanner is unavailable | Closed for prompt and pre-tool by default (configurable) | Allow with a warning by default (configurable to block) |
| Licence | MIT | MIT (CLI); detection runs on GitGuardian's service |

### Detection eval

A small synthetic eval ran both tools on the same fixtures: 12 secret categories x 5 runtime-generated fakes, plus 22 negatives (gitleaks 8.30.1 with this plugin's config, ggshield 1.57.0). Only fake data was sent to GitGuardian.

| | gitleaks | ggshield |
|---|---|---|
| Fake secrets detected (of 60) | 57 | 30 |
| False positives (of 22 negatives) | 1 | 0 |
| Latency | about 23 ms per local scan | 1.83 s for one 82-file directory scan (network) |

How to read this:

- The fixtures are fakes. gitleaks matches by pattern and does not validate, so it flags any well-formed fake. ggshield found nothing in the AWS, GitHub, Stripe, npm, SendGrid and database URL fakes, which probably reflects GitGuardian filtering or validating fake values (an unverified assumption). Real, live credentials may be detected where these fakes were not.
- ggshield caught the `password = "..."` fakes that gitleaks sometimes missed (gitleaks 2 of 5, ggshield 5 of 5).
- The corpus is small and was run once. It shows pattern detection on fake data, not real-world accuracy. The one independent study found (Basak et al., arXiv 2307.00714) did not compare these two tools head to head.
- To reproduce, see `evals/compare.py` (needs gitleaks and an authenticated ggshield, which sends the fixtures to GitGuardian).

## Development

```
python3 -m unittest discover -s tests
```

`tests/LIVE.md` records the live Claude Code verification: recorded hook input shapes, how list settings arrive, how to repeat the checks with `--plugin-dir`, and measured latency (median about 65 ms per event).

## License

MIT. See `LICENSE`.
