# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately using GitHub private vulnerability reporting: open the repository's Security tab and choose "Report a vulnerability". Do not open a public issue for a security problem.

Include the plugin version, your Claude Code and gitleaks versions, and steps to reproduce. Do not include real secrets in your report.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Scope

In scope: a way to get a secret past the guard that the README does not list under Limitations, a crash or failure path that allows input it should block, a secret value appearing in output or messages, or a protected-path bypass.

Out of scope: the known gaps documented in the README Limitations section, vulnerabilities in gitleaks itself (report those to the gitleaks project), and issues in Claude Code itself.

## Data handling

No data leaves your machine. The plugin makes no network calls, sends no telemetry and writes no log.
