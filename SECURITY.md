# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately by email to security@devkind.com.au. If the repository's Security tab offers "Report a vulnerability", you can use GitHub private vulnerability reporting instead. Do not open a public issue for a security problem.

Include the plugin version, your Claude Code and gitleaks versions, and steps to reproduce. Do not include real secrets in your report.

## Supported versions

The latest release and the tip of `main` are supported.

## Scope

In scope: a way to get a secret past the guard that [`docs/SETTINGS.md`](docs/SETTINGS.md) does not list under Limitations, a crash or failure path that allows input it should block, a secret value appearing in output or messages, or a protected-path bypass.

Out of scope: the known gaps documented in the Limitations section of `docs/SETTINGS.md`, vulnerabilities in gitleaks itself (report those to the gitleaks project), and issues in Claude Code itself.

## Data handling

No data leaves your machine. The plugin makes no network calls, sends no telemetry and writes no log.
