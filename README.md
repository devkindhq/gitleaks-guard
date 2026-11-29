# gitleaks-guard: stop secrets leaking through Claude Code

gitleaks-guard is a Claude Code plugin that blocks secrets in prompts, tool input and tool output using [gitleaks](https://github.com/gitleaks/gitleaks). It runs locally with no network calls or telemetry, guards credential files such as `.env` and `*.pem`, and is MIT licensed.

## Results

In a synthetic eval, gitleaks-guard detected 57 of 60 fake secret fixtures; GitGuardian's ggshield AI hook detected 30 of the same 60, scanned with gitleaks 8.30.1 and ggshield 1.57.0 ([method and full results](evals/RESULTS.md)).

| | gitleaks-guard | ggshield |
|---|---|---|
| Fake secrets detected (of 60) | 57 | 30 |
| Scanning | Local, no network | Remote, via the GitGuardian API |

Caveat: the fixtures are synthetic fakes and both tools do pattern detection only, so this measures pattern coverage, not real-world accuracy.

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
| PostToolUse (all tools) | Scans tool output. In `redact` mode, Bash-shaped output with a secret is replaced with a notice. |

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

## Development

```
python3 -m unittest discover -s tests
```

`tests/LIVE.md` records the live Claude Code verification: recorded hook input shapes, how list settings arrive, and measured latency (median about 65 ms per event).

## Built by Devkind

Maintained by Uzair Ahmed.

## License and contributing

MIT licensed, see [`LICENSE`](LICENSE). Contributions are welcome, see [`CONTRIBUTING.md`](CONTRIBUTING.md). Full settings and limitations are in [`docs/SETTINGS.md`](docs/SETTINGS.md).
