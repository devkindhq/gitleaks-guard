<p align="center">
  <img src="assets/social-preview.png" alt="gitleaks-guard: stop secrets leaking through Claude Code" width="640"/>
</p>

# gitleaks-guard: stop secrets leaking through Claude Code

gitleaks-guard is a Claude Code plugin that blocks secrets in prompts, tool input and tool output using [gitleaks](https://github.com/gitleaks/gitleaks). It runs locally with no network calls or telemetry, guards credential files such as `.env` and `*.pem`, and is MIT licensed.

Secrets pasted into prompts or printed by tools reach the model and can end up in session transcripts. gitleaks-guard checks each prompt, tool call and tool result before that happens.

## Results

In a small synthetic eval, gitleaks-guard detected 57 of 60 fake secrets. GitGuardian's ggshield 1.57.0 (`ggshield secret scan path`) detected 30 of the same 60. gitleaks-guard used gitleaks 8.30.1 ([method and full results](evals/RESULTS.md)).

| | gitleaks-guard | ggshield |
|---|---|---|
| Fake secrets detected (of 60) | 57 | 30 |
| False positives (of 22 negatives) | 1 | 0 |
| Scanning | Local, no network | Remote, via the GitGuardian API |

How to read this: the fixtures are fakes, so this measures pattern coverage, not real-world accuracy. gitleaks does not validate, so it flags any well-formed fake. ggshield found none of the AWS, GitHub, Stripe, npm, SendGrid and database URL fakes, which probably reflects GitGuardian filtering or validating fake values (an unverified assumption). ggshield caught more of the `password = "..."` fakes (5 of 5, gitleaks 2 of 5).

## Quickstart

1. `/plugin marketplace add devkindhq/gitleaks-guard`
2. `/plugin install gitleaks-guard@devkindhq`

The hooks are active with the defaults below. To try a local checkout for one session instead, run `claude --plugin-dir /path/to/gitleaks-guard`.

## Requirements

- Claude Code 2.1.295 or later (needed for the `onFailure` hook setting, so a crashed guard blocks instead of allowing).
- gitleaks 8.x, on `PATH` or set through `gitleaks_path`.
- Python 3.9 or later (`python3` on `PATH`).

## What the hooks do

All three hooks run `scripts/guard.py`. Findings report the rule id and the line and column of a match only, never the secret value.

| Hook | What it does |
| --- | --- |
| UserPromptSubmit | Scans the prompt. In `block` mode, a prompt containing a secret is blocked. |
| PreToolUse (all tools) | Checks tool input against protected paths and scans it for secrets. In `block` mode, a hit denies the tool call. |
| PostToolUse (all tools) | Scans tool output. In `redact` mode, Bash-shaped output with a secret is replaced with a notice. Output of other tools, such as Read, reaches the model with a warning only. |

The shipped gitleaks config (`config/gitleaks.toml`) extends the gitleaks default rules and adds a rule for credentials embedded in URLs, such as `scheme://user:password@host`.

## Settings

The defaults below block prompts and tool input that contain a secret, and redact matching Bash output. Every mode, timeout and path list is configurable; see [`docs/SETTINGS.md`](docs/SETTINGS.md) for the full settings reference, scan-behaviour notes, failure modes and known limitations.

| Setting | Default | Meaning |
| --- | --- | --- |
| `prompt_mode` | `block` | Secret in a prompt: `block`, `warn` or `off`. |
| `pretool_mode` | `block` | Secret or protected path in tool input: `block`, `warn` or `off`. |
| `posttool_mode` | `redact` | Secret in tool output: `redact`, `warn` or `off`. |
| `protected_paths` | `.env`, `*.pem`, `*.key`, `~/.ssh/*`, and more | Globs of files tools may not touch. |
| `config_file` | shipped config | Path to your own gitleaks config. |

An invalid setting value falls back to its default. A scan that fails closed blocks the prompt or tool call; see `docs/SETTINGS.md` for how each hook fails open or closed.

## Other agents

The repository also carries a portable plugin layer, so any Agent Plugins v1.1.0 client can load it from the repository root:

- `plugin.json` is the plugin manifest.
- `hooks.json` registers the same three hooks (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`). Each one runs `python3 ${PLUGIN_ROOT}/scripts/guard.py`, with the path variable expanded by the client.

The prerequisite is the same as above: gitleaks 8.x on `PATH`, or set through `gitleaks_path`, and `python3` on `PATH`.

Blocking is portable because the hook uses the exit-code contract rather than a client-specific setting: the guard exits with status 2 and a reason on stderr to block a prompt or a tool call, and exits 0 otherwise. Clients that honour that contract get the same `block` behaviour; the post-tool hook never blocks and reports through its JSON output instead.

Other harnesses name their hook events and fields differently (for example `pre_tool_call`, `BeforeTool`, `preToolUse`, `toolName`/`toolArgs`). The guard normalises every spelling it knows about onto the three events above before scanning, reads the prompt, tool name, tool arguments and tool result under any of their documented field names, and applies the protected-path check to the shell tool under every documented name (`Bash`, `bash`, `Shell`, `terminal`, `run_shell_command`, `execute_bash`, `exec`, ...). An event name it does not recognise is no longer allowed silently: it follows the `prompt_failure` and `pretool_failure` settings, so by default it is blocked with `unrecognised hook event` on stderr, and it is allowed with a warning only when both settings are `open`. A post-tool event never blocks.

Settings arrive as environment variables named `PLUGIN_OPTION_<setting>`, with the same names, defaults and value formats as the table above. The Claude Code settings namespace is read as a fallback when a `PLUGIN_OPTION_` variable is not set, so the same checkout works in both.

The Claude Code layout (`.claude-plugin/` and `hooks/hooks.json`) is unchanged and still what Claude Code loads.

## Development

```
python3 -m unittest discover -s tests
```

`tests/LIVE.md` records the live Claude Code verification: recorded hook input shapes, how list settings arrive, and measured latency (median about 65 ms per event).

## Built by Devkind

Maintained by [Devkind](https://devkind.com.au).

## License and contributing

MIT licensed, see [`LICENSE`](LICENSE). Contributions are welcome, see [`CONTRIBUTING.md`](CONTRIBUTING.md). Full settings and limitations are in [`docs/SETTINGS.md`](docs/SETTINGS.md).
