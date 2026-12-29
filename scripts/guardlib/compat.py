"""Normalise hook events from different agent harnesses into the three canonical events.

Every harness that runs command hooks puts one JSON object on stdin, but they disagree
on the event-name spelling and on the field names. The guard only knows
UserPromptSubmit / PreToolUse / PostToolUse and the Claude Code field names, so an
event spelled any other way used to be allowed without a scan. This module maps the
spellings verified in the harness documentation onto the canonical names before dispatch.

Normalisation is by a folded key: lowercase, then every ``_`` and ``-`` removed, so
``PreToolUse``, ``preToolUse``, ``pre_tool_call`` and ``pre-tool-call`` all fold to the
same key. Names that are not in the table are classified by shape (see classify_event),
and whatever is still unrecognised is reported as such so the caller can fail closed.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

PROMPT, PRE, POST = "UserPromptSubmit", "PreToolUse", "PostToolUse"

# Folded event name -> canonical event. Only spellings verified in harness docs.
_EVENT_TABLE: Dict[str, str] = {
    # Claude Code, Codex, Copilot (PascalCase alias), Devin Local / ex-Windsurf, Kiro,
    # Cursor Terminal UI, Agent Plugins 1.1.0 hooks.json
    "pretooluse": PRE,
    "posttooluse": POST,
    "userpromptsubmit": PROMPT,
    # Copilot native camelCase (folds to the same keys as the PascalCase alias)
    "userpromptsubmitted": PROMPT,
    # Gemini CLI
    "beforetool": PRE,
    "aftertool": POST,
    "beforeagent": PROMPT,
    # Snake-case tool-call hooks (one agent's shell-hook bridge uses these)
    "pretoolcall": PRE,
    "posttoolcall": POST,
    "prellmcall": PROMPT,
    # Cursor Agents Window
    "beforesubmitprompt": PROMPT,
    "beforeshellexecution": PRE,
    "aftershellexecution": POST,
}

# Field spellings per canonical key, in priority order. Only names verified in docs.
_PROMPT_KEYS = ("prompt", "user_message", "input")
_TOOL_NAME_KEYS = ("tool_name", "toolName")
_TOOL_ARGS_KEYS = ("tool_input", "toolArgs", "toolInput", "args")
# One harness nests its non-tool kwargs under "extra" and reports the tool result as
# `result` (a JSON string); another sends tool_response {output}.
_TOOL_RESULT_KEYS = ("tool_response", "tool_result", "toolResult", "tool_output", "result", "output")

# Tool names under which a harness runs shell commands. Only names verified in docs:
# Bash and PowerShell (one IDE agent), Bash (two others and one camelCase alias),
# bash/powershell (that alias's native dialect), Shell (one IDE agent), run_shell_command
# (one CLI), execute_bash/execute_pwsh (another IDE agent), terminal (one agent's shell
# bridge), exec (another CLI). Every one carries the command under a `command` key.
SHELL_TOOLS = frozenset({
    "Bash", "PowerShell", "bash", "powershell", "Shell", "run_shell_command",
    "execute_bash", "execute_pwsh", "terminal", "exec",
})


def fold(name: str) -> str:
    """Lowercase and drop every underscore and hyphen."""
    return name.lower().replace("_", "").replace("-", "")


def classify_event(name: str) -> Optional[str]:
    """Best-effort canonical event for an unlisted spelling, or None.

    Post-tool wins first so a post event is never treated as a blocking one.
    """
    key = fold(name)
    if ("post" in key or "after" in key) and "tool" in key:
        return POST
    if "pre" in key and "tool" in key:
        return PRE
    if ("prompt" in key or ("user" in key and "message" in key)
            or ("pre" in key and "llm" in key) or key == "beforeagent"):
        return PROMPT
    return None


def normalise_event(raw: object) -> Tuple[Optional[str], bool]:
    """Return (canonical event or None, recognised_by_table).

    A non-string event name is treated as unknown.
    """
    if not isinstance(raw, str):
        return None, False
    key = fold(raw)
    if key in _EVENT_TABLE:
        return _EVENT_TABLE[key], True
    return classify_event(raw), False


def infer_event(event: dict) -> Optional[str]:
    """Infer the canonical event when hook_event_name is absent (Copilot native camelCase).

    A tool result field means the tool already ran (post). Tool arguments without a
    result are treated as a pending call (pre) so a secret is blocked rather than
    merely reported. A prompt field means a prompt event. Otherwise None.
    """
    if _first(event, _TOOL_RESULT_KEYS) is not None:
        return POST
    if _first(event, _TOOL_ARGS_KEYS) is not None or _first(event, _TOOL_NAME_KEYS) is not None:
        return PRE
    if _first(event, _PROMPT_KEYS) is not None:
        return PROMPT
    return None


_EVENT_NAME_KEYS = ("hook_event_name", "hookEventName")


def event_name(event: dict) -> object:
    """The raw event name under either documented spelling of the key."""
    for k in _EVENT_NAME_KEYS:
        if k in event:
            return event[k]
    return None


def _first(event: dict, keys: Tuple[str, ...]) -> object:
    for k in keys:
        if k in event:
            return event[k]
    return None


def _maybe_parse(value: object) -> object:
    if isinstance(value, str) and value[:1] in "{[":
        import json
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def canonical_event(event: dict) -> dict:
    """Return a copy of event with the canonical keys filled from every known spelling.

    Existing canonical keys win, so a Claude Code payload is untouched, except that a
    tool_input or tool_response that arrives as a JSON string is parsed. Values are
    copied, never mutated; the original event is left as received. A harness that nests
    its extra fields (one puts ``user_message`` and ``result`` under ``extra``) is read too.
    """
    sources = [event]
    extra = event.get("extra")
    if isinstance(extra, dict):
        sources.append(extra)
    out = dict(event)
    prompt = _first_in(sources, _PROMPT_KEYS)
    if isinstance(prompt, str) and not isinstance(out.get("prompt"), str):
        out["prompt"] = prompt
    name = _first_in(sources, _TOOL_NAME_KEYS)
    if isinstance(name, str) and not isinstance(out.get("tool_name"), str):
        out["tool_name"] = name
    if out.get("tool_input") is None:
        args = _first_in(sources, _TOOL_ARGS_KEYS)
        if args is not None:
            out["tool_input"] = _maybe_parse(args)
    if isinstance(out.get("tool_input"), str):
        out["tool_input"] = _maybe_parse(out["tool_input"])
    if out.get("tool_response") is None:
        result = _first_in(sources, _TOOL_RESULT_KEYS)
        if result is not None:
            out["tool_response"] = _maybe_parse(result)
    if isinstance(out.get("tool_response"), str):
        out["tool_response"] = _maybe_parse(out["tool_response"])
    return out


def _first_in(sources: List[dict], keys: Tuple[str, ...]) -> object:
    for source in sources:
        for k in keys:
            if k in source:
                return source[k]
    return None


def is_shell_tool(name: object) -> bool:
    return isinstance(name, str) and name in SHELL_TOOLS
