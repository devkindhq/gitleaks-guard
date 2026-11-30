# Contributing to gitleaks-guard

Thanks for helping. This plugin is a security tool, so changes are kept small and well tested.

## Development setup

1. Clone the repository.
2. Install gitleaks 8.x and make sure `gitleaks` is on `PATH`.
3. Use Python 3.9 or later (`python3`).
4. To try the plugin in a Claude Code session: `claude --plugin-dir /path/to/gitleaks-guard`.

There is nothing to install for the plugin itself.

## Run the tests

```
python3 -m unittest discover -s tests
```

All tests must pass before you open a pull request.

## Rules

- Standard library only. Do not add third-party Python dependencies.
- Python 3.9 compatible. Do not use syntax or library features newer than 3.9.
- Test-driven: write a failing test first, then the change that makes it pass.
- No real secrets in tests, fixtures or docs. Not even expired or revoked ones.
- Fake secrets in tests are generated at runtime (built from parts when the test runs), so that no secret-shaped string is committed to the repository.
- Findings must never include a secret value, only the rule id and position.
- Keep the Limitations section of `docs/SETTINGS.md` accurate. If a change adds or removes a known gap, update it.

## Pull requests

- One focused change per pull request.
- Describe what changed and how you tested it.
- Do not include client names or personal data in code, tests or docs.
