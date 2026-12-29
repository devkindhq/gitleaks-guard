from __future__ import annotations

import json
import os
import re
import sys
from typing import Mapping, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# guardlib is imported lazily inside _run so an import failure is converted
# to the failure behaviour instead of escaping with exit 1 and a traceback.
# Invariant: no path exits with anything other than 0 or 2, or prints a
# traceback (exit 1 is non-blocking in Claude Code, so it would fail open).

PROMPT, PRE, POST = "UserPromptSubmit", "PreToolUse", "PostToolUse"
Out = Tuple[int, str, str]  # exit_code, stdout, stderr


def _failure_result(event_name: Optional[str], mode: str, err: BaseException) -> Out:
    # Fixed text plus the exception class name only. Never input text.
    msg = "gitleaks-guard: internal error (%s); input could not be checked." % type(err).__name__
    if mode == "closed":
        if event_name == PROMPT:
            out = {"decision": "block", "reason": msg + " The prompt was blocked.",
                   "hookSpecificOutput": {"hookEventName": PROMPT, "suppressOriginalPrompt": True}}
            return 0, json.dumps(out), ""
        if event_name == PRE:
            return 2, "", msg + " The tool call was blocked."
        if event_name is None:
            return 2, "", msg + " The event was blocked."
    # open (or post-tool, which cannot block): allow with a loud warning
    return 0, json.dumps({"systemMessage": msg + " It was NOT scanned and was allowed."}), ""


def _failure_mode(event_name: Optional[str], settings: object) -> str:
    if settings is None:
        return "closed"
    if event_name == PROMPT:
        return settings.prompt_failure  # type: ignore[attr-defined]
    if event_name == PRE:
        return settings.pretool_failure  # type: ignore[attr-defined]
    if event_name == POST:
        return settings.posttool_failure  # type: ignore[attr-defined]
    # Event type unknown (malformed input): closed unless BOTH blocking
    # events are configured open, in which case allow with a warning.
    both_open = (settings.prompt_failure == "open"  # type: ignore[attr-defined]
                 and settings.pretool_failure == "open")  # type: ignore[attr-defined]
    return "open" if both_open else "closed"


def _sniff_event(text: str) -> Optional[str]:
    # Cheap fallback when guardlib cannot be imported: PostToolUse cannot
    # block anyway, so it must not exit 2.
    m = re.search(r'"hook_event_name"\s*:\s*"(\w+)"', text)
    return m.group(1) if m and m.group(1) in (PROMPT, PRE, POST) else None


def _unrecognised_result(reason: str, settings: object) -> Out:
    # An event name that is still unknown after normalisation is not allowed silently.
    # The content could be a prompt or a tool call in a vocabulary this guard has not
    # seen, so it follows the failure settings: blocked unless both blocking events are
    # configured open, in which case it is allowed with a loud warning.
    mode = _failure_mode(None, settings)
    msg = "gitleaks-guard: %s; input could not be checked." % reason
    if mode == "closed":
        return 2, "", msg + " The event was blocked."
    return 0, json.dumps({"systemMessage": msg + " It was NOT scanned and was allowed."}), ""


def _run(stdin_text: str, env: Mapping[str, str], state: dict) -> Out:
    from guardlib import handlers
    from guardlib.compat import canonical_event, event_name, infer_event, normalise_event
    from guardlib.settings import load_settings

    event = json.loads(stdin_text)
    if not isinstance(event, dict):
        raise ValueError("event is not an object")
    raw_name = event_name(event)
    name, _listed = normalise_event(raw_name)
    if name is None and raw_name is None:
        # Some harnesses (one native camelCase dialect) send no hook_event_name at all.
        name = infer_event(event)
    if name not in (PROMPT, PRE, POST):
        settings = load_settings(env)
        state["settings"] = settings
        reason = "unrecognised hook event" if isinstance(raw_name, str) else "missing hook_event_name"
        return _unrecognised_result(reason, settings)
    state["event"] = name
    settings = load_settings(env)
    state["settings"] = settings
    handler = {PROMPT: handlers.handle_prompt, PRE: handlers.handle_pretool,
               POST: handlers.handle_posttool}[name]
    r = handler(canonical_event(event), settings)
    return r.exit_code, r.stdout, r.stderr


def _emit(stream: object, text: str) -> None:
    if text:
        stream.write(text)  # type: ignore[attr-defined]
        stream.flush()  # type: ignore[attr-defined]


def _silence_streams() -> None:
    # Stop interpreter-exit flush errors on a broken pipe (would exit 120).
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
    except Exception:
        pass


def main(stdin_text: str, env: Mapping[str, str]) -> int:
    state: dict = {"event": None, "settings": None}
    try:
        code, out, err = _run(stdin_text, env, state)
    except BaseException as exc:  # noqa: BLE001 - nothing may escape, incl. SystemExit
        settings = state["settings"]
        if settings is None:
            try:
                from guardlib.settings import load_settings
                settings = load_settings(env)
            except BaseException:  # noqa: BLE001
                settings = None
        event = state["event"] or (_sniff_event(stdin_text) if settings is None else None)
        code, out, err = _failure_result(event, _failure_mode(event, settings), exc)
    try:
        _emit(sys.stdout, out)
        _emit(sys.stderr, err)
    except BaseException:  # noqa: BLE001 - broken pipe etc.
        _silence_streams()
        # Cannot deliver the verdict: block (2) unless the event cannot block.
        return 0 if state["event"] == POST else 2
    return code if code in (0, 2) else 2


def _cli() -> int:
    try:
        raw = sys.stdin.buffer.read()
    except BaseException:  # noqa: BLE001
        raw = b""
    text = raw.decode("utf-8", errors="replace")
    try:
        return main(text, os.environ)
    except BaseException:  # noqa: BLE001 - last resort
        return 2


if __name__ == "__main__":
    sys.exit(_cli())
