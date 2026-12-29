from __future__ import annotations

import json
from dataclasses import dataclass
from typing import List, Optional

from .compat import is_shell_tool
from .extract import iter_strings, response_text, tool_globs, tool_paths
from .paths import bash_command_hits, glob_could_match_protected, match_protected
from .scan import Finding, ScanError, scan_text
from .settings import Settings


@dataclass(frozen=True)
class Result:
    exit_code: int
    stdout: str
    stderr: str


ALLOW = Result(0, "", "")


def _describe(findings: List[Finding]) -> str:
    seen: List[str] = []
    for f in findings:
        item = "%s (line %d, column %d)" % (f.rule_id, f.line, f.column)
        if item not in seen:
            seen.append(item)
    return ", ".join(seen)


def _failure_setting(err: ScanError, event_setting: str, settings: Settings) -> str:
    return "oversize_failure" if err.kind == "oversize" else event_setting


def _scan_failure_message(err: ScanError, event: str, setting: str) -> str:
    if err.kind == "missing":
        what = (
            "gitleaks was not found, so nothing could be scanned. Install gitleaks "
            "(for example `brew install gitleaks`) or set the plugin setting "
            "`gitleaks_path` to the binary."
        )
    elif err.kind == "timeout":
        what = "the gitleaks scan timed out. Raise `scan_timeout_seconds` if this repeats."
    elif err.kind == "oversize":
        what = "the input is larger than `max_input_megabytes`, so it was not scanned."
    else:
        what = "the gitleaks scan failed."
    return "gitleaks-guard: %s (%s failure setting `%s`)" % (what, event, setting)


def _prompt_block(reason: str) -> Result:
    out = {
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "suppressOriginalPrompt": True,
        },
    }
    return Result(0, json.dumps(out), "")


def _warn(message: str) -> Result:
    return Result(0, json.dumps({"systemMessage": message}), "")


def handle_prompt(event: dict, settings: Settings) -> Result:
    if settings.prompt_mode == "off":
        return ALLOW
    prompt = event.get("prompt")
    if not isinstance(prompt, str):
        return ALLOW
    try:
        findings = scan_text(prompt, settings)
    except ScanError as err:
        name = _failure_setting(err, "prompt_failure", settings)
        msg = _scan_failure_message(err, "prompt", name)
        if getattr(settings, name) == "closed":
            return _prompt_block(msg + ". The prompt was blocked.")
        return _warn(msg + ". The prompt was NOT scanned and was allowed.")
    if not findings:
        return ALLOW
    detail = _describe(findings)
    if settings.prompt_mode == "block":
        return _prompt_block(
            "gitleaks-guard blocked this prompt: possible secret found: %s. "
            "Remove it and resend." % detail
        )
    return _warn("gitleaks-guard warning: possible secret in prompt: %s." % detail)


def handle_pretool(event: dict, settings: Settings) -> Result:
    if settings.pretool_mode == "off":
        return ALLOW
    tool_input = event.get("tool_input")
    problems: List[str] = []
    cwd = event.get("cwd")
    if not isinstance(cwd, str):
        cwd = None

    for path in tool_paths(tool_input):
        glob = match_protected(path, settings, cwd)
        if glob is not None:
            problems.append("file path matches protected pattern %s" % glob)
    for pattern in tool_globs(tool_input):
        if glob_could_match_protected(pattern, settings):
            problems.append("glob %s could match a protected pattern" % pattern)
    # The shell tool is named differently by other harnesses (bash, shell, terminal, ...);
    # the command-key check applies to every verified spelling.
    if is_shell_tool(event.get("tool_name")) and isinstance(tool_input, dict):
        command = tool_input.get("command")
        if isinstance(command, str):
            for token in bash_command_hits(command, settings, cwd):
                glob = match_protected(token, settings, cwd)
                problems.append("command names a path matching protected pattern %s" % glob)

    findings: List[Finding] = []
    try:
        findings = scan_text("\n".join(iter_strings(tool_input)), settings)
    except ScanError as err:
        name = _failure_setting(err, "pretool_failure", settings)
        msg = _scan_failure_message(err, "pre-tool", name)
        if problems and settings.pretool_mode == "block":
            # The path guard is independent of gitleaks, so its hits block whatever the failure setting.
            return Result(2, "", "gitleaks-guard blocked this tool call: %s; also %s." % ("; ".join(problems), msg))
        if problems:
            return _warn("gitleaks-guard warning: %s; also %s. The tool call was NOT scanned and was allowed."
                         % ("; ".join(problems), msg))
        if getattr(settings, name) == "closed":
            return Result(2, "", msg + ". The tool call was blocked.")
        return _warn(msg + ". The tool call was NOT scanned and was allowed.")
    if findings:
        problems.append("possible secret in tool input (position in scanned input): %s" % _describe(findings))

    if not problems:
        return ALLOW
    detail = "; ".join(problems)
    if settings.pretool_mode == "block":
        return Result(2, "", "gitleaks-guard blocked this tool call: %s." % detail)
    return _warn("gitleaks-guard warning: %s." % detail)


def _post_output(context: str, redacted_notice: Optional[str], response: object) -> Result:
    hso = {"hookEventName": "PostToolUse", "additionalContext": context}
    if redacted_notice is not None:
        src = response if isinstance(response, dict) else {}
        hso["updatedToolOutput"] = {
            "stdout": redacted_notice,
            "stderr": "",
            "interrupted": src.get("interrupted") is True,
            "isImage": src.get("isImage") is True,
        }
    return Result(0, json.dumps({"systemMessage": context, "hookSpecificOutput": hso}), "")


def handle_posttool(event: dict, settings: Settings) -> Result:
    # Post-tool never exits 2: the tool already ran, so nothing can be blocked.
    if settings.posttool_mode == "off":
        return ALLOW
    response = event.get("tool_response")
    bash_shaped = (
        isinstance(response, dict)
        and isinstance(response.get("stdout"), str)
        and isinstance(response.get("stderr"), str)
    )
    try:
        findings = scan_text(response_text(response), settings)
    except ScanError as err:
        name = _failure_setting(err, "posttool_failure", settings)
        msg = _scan_failure_message(err, "post-tool", name)
        if getattr(settings, name) == "closed" and bash_shaped:
            # Fail closed: withhold the unscanned output from Claude.
            notice = "gitleaks-guard withheld this output because it could not be scanned."
            return _post_output(msg + ". The output was withheld.", notice, response)
        return _post_output(msg + ". The output was NOT scanned and was passed through.", None, response)
    if not findings:
        return ALLOW
    detail = _describe(findings)
    if settings.posttool_mode == "redact" and bash_shaped:
        notice = "gitleaks-guard redacted this output: possible secret found: %s." % detail
        return _post_output(
            "gitleaks-guard redacted tool output: possible secret found: %s." % detail, notice, response
        )
    return _post_output(
        "gitleaks-guard warning: possible secret in tool output: %s. "
        "Do not repeat it and consider rotating it." % detail,
        None,
        response,
    )
