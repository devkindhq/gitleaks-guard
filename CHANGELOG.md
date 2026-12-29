# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Agent Plugins v1.1.0 portability layer: root `plugin.json` and a spec-shaped root `hooks.json`, so the plugin can be loaded by any Agent Plugins client from the repository root.
- `$schema` in `.claude-plugin/plugin.json` (ignored by Claude Code at load; keeps the schema version in step with the portable files).
- Settings are read from `PLUGIN_OPTION_` environment variables first, then `CLAUDE_PLUGIN_OPTION_` as the fallback. Names, defaults and value formats are unchanged.
- README section "Other agents" describing the portable layer.
- Hook event names and field names from other harnesses are normalised onto the three hook events before scanning (for example `pre_tool_call`, `BeforeTool`, `preToolUse`, `toolName`/`toolArgs`, `toolResult`), and the protected-path check applies to the shell tool under every documented name. `tests/test_harness_compat.py` covers each documented stdin shape.

### Changed
- **Behaviour change:** an unrecognised `hook_event_name` used to be allowed without a scan (exit 0, no output). It now fails closed through the existing `prompt_failure` and `pretool_failure` settings: blocked with `unrecognised hook event` on stderr by default, and allowed with a warning only when both settings are `open`. A missing or non-string event name behaves the same way. A post-tool event still never blocks.

## [0.2.0] - 2026-11-29

### Added
- `displayName`, `author.url`, `homepage`, `keywords` and `icon` in `.claude-plugin/plugin.json`, for Claude plugin directory readiness.
- `.claude-plugin/icon.png` and `assets/social-preview.png`.
- `CODE_OF_CONDUCT.md`, `.github/ISSUE_TEMPLATE/bug_report.md`, `.github/ISSUE_TEMPLATE/config.yml` and `.github/PULL_REQUEST_TEMPLATE.md`.
- CI workflow that runs the tests on Python 3.9 and 3.15 with a checksum-pinned gitleaks 8.30.1.
- `docs/SETTINGS.md`, the full settings reference, scan behaviour, failure modes, limitations and ggshield comparison, moved out of the README.

### Changed
- Manifest and marketplace descriptions now state that the plugin runs fully local, with no network calls and no telemetry.
- README shortened to a summary that links to `docs/SETTINGS.md`.
- Security and conduct reports go to security@devkind.com.au. `SECURITY.md` now supports the latest release and `main`.

### Fixed
- A path-guard test no longer needs a real `~/.ssh/id_rsa` on the machine that runs it.

## [0.1.0] - 2026-11-29

### Added
- Initial public release: PreToolUse, PostToolUse and UserPromptSubmit hooks that scan with gitleaks and guard credential files.
- `userConfig` settings for prompt, pre-tool and post-tool modes, failure behaviour, protected paths and allowlist paths.
- Test suite, `CONTRIBUTING.md`, `SECURITY.md` and `LICENSE`.
