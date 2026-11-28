# Live verification in Claude Code

Claude Code version: 2.1.332. Date: 2026-11-29. Run from a throwaway directory outside the repo, non-interactive, `--model haiku`, with `--setting-sources project` so user-level hooks do not interfere. Secrets are runtime-generated fakes from `tests/helpers.py`. 6 live sessions were used.

## How to repeat

Load the plugin for one session and supply options through a per-session settings JSON (the plugin id for `--plugin-dir` is `gitleaks-guard@inline`):

    claude -p "<prompt>" --model haiku --plugin-dir ~/Sites/gitleaks-guard --setting-sources project \
      --settings '{"pluginConfigs":{"gitleaks-guard@inline":{"options":{"prompt_mode":"warn"}}}}' \
      --allowedTools Read Bash --output-format text

To discover shapes, copy the plugin to a scratch dir and point hooks.json at a wrapper that records key names and types (never values) to a file, then execs scripts/guard.py. The wrapper is not in the repo.

## Recorded shapes (key names and types only)

Common event keys: session_id, transcript_path, cwd, prompt_id, permission_mode, hook_event_name (all str); effort (dict, tool events); tool_name (str), tool_input (dict), tool_use_id (str); PostToolUse adds tool_response and duration_ms (int).

UserPromptSubmit adds `prompt` (str).

tool_input:
- Write: file_path, content
- Edit: file_path, old_string, new_string, replace_all (bool)
- Read: file_path
- Bash: command, description
- Glob: pattern, path
- MultiEdit, NotebookEdit: not verified (not exercised, extract.PATH_KEYS already covers file_path and notebook_path)

tool_response (PostToolUse):
- Bash: stdout (str), stderr (str), interrupted (bool), isImage (bool), noOutputExpected (bool). Matches the handler assumption (dict with str stdout and stderr). `updatedToolOutput` is built with stdout, stderr, interrupted, isImage only; noOutputExpected is omitted and Claude Code accepted it (the redacted output reached the model).
- Write: type, filePath, content, structuredPatch, originalFile, userModified
- Edit: filePath, oldString, newString, originalFile, structuredPatch, userModified, replaceAll
- Read: type, file{filePath, content, numLines, startLine, totalLines}
- Glob: filenames[], durationMs, numFiles, truncated, totalMatches, countIsComplete

## List option encoding

`multiple: true` options are exported as ONE comma joined string, for example CLAUDE_PLUGIN_OPTION_PROTECTED_PATHS=`*.secretx,tmp/*`, and `["a{1,3}x","b"]` arrives as `a{1,3}x,b`. It is not JSON and not newline separated, and an item that itself contains a comma cannot be told apart from a separator. Options left unset (including manifest array defaults) are NOT exported, so the code defaults apply. Fix made: `settings.parse_list` now splits on commas only outside `{}`, `[]`, `()` (tests added). A literal comma outside brackets in a regex still splits (cannot be fixed on the plugin side).

## Checks

| Check | Result |
| --- | --- |
| Plugin loads via --plugin-dir, hooks fire for UserPromptSubmit, PreToolUse, PostToolUse | PASS |
| Fake GitHub token in prompt is blocked | PASS ("UserPromptSubmit operation blocked by hook: ... possible secret found: github-pat") |
| Fake AWS key in a Bash command is denied, command not run | PASS (prompt_mode=warn used so the prompt itself passed) |
| Read of a dummy `.env` in the work dir is denied | PASS |
| Clean Bash command (`echo clean-ok`) runs | PASS |
| Bash output containing a fake token is redacted before the model sees it | PASS (model reported redaction notice, did not see the raw text) |
| gitleaks missing (gitleaks_path=/nonexistent/gitleaks) shows closed-failure message | PASS ("gitleaks was not found ... The prompt was blocked.") |
| onFailure "block" honoured on 2.1.332 | PASS (crashing guard with exit 1 on PreToolUse blocked Bash: "failed; blocking because onFailure is block"; the command did not run) |
| Settings supplied via pluginConfigs reach hooks as CLAUDE_PLUGIN_OPTION_* | PASS |
| MultiEdit, NotebookEdit shapes | not verified (not exercised) |
| Renaming gitleaks on PATH itself | not done; equivalent path covered by the nonexistent gitleaks_path check (same ScanError missing) |

## Latency

Direct invocation of `python3 scripts/guard.py`, 20 runs each, realistic events (includes interpreter start and a gitleaks scan):
- PreToolUse Bash: median 68 ms (min 60, max 348)
- UserPromptSubmit: median 63 ms (min 58, max 73)

In session (wrapper measured guard.py only): 64 to 80 ms per event (first prompt 578 ms, a cold start).
