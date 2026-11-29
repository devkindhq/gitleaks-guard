# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-11-29

### Added
- `displayName`, `author.url`, `homepage`, `keywords` and `icon` in `.claude-plugin/plugin.json`, for Claude plugin directory and Glama listing readiness.
- `.claude-plugin/icon.png` and its `assets/icon.svg` source.
- `CODE_OF_CONDUCT.md`, `.github/ISSUE_TEMPLATE/bug_report.md`, `.github/ISSUE_TEMPLATE/config.yml` and `.github/PULL_REQUEST_TEMPLATE.md`.

### Changed
- Manifest and marketplace descriptions now state that the plugin runs fully local, with no network calls and no telemetry.

## [0.1.0] - 2026-11-29

### Added
- Initial public release: PreToolUse, PostToolUse and UserPromptSubmit hooks that scan with gitleaks and guard credential files.
- `userConfig` settings for prompt, pre-tool and post-tool modes, failure behaviour, protected paths and allowlist paths.
- Test suite, `CONTRIBUTING.md`, `SECURITY.md` and `LICENSE`.
