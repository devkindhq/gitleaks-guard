# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
