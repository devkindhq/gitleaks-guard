"""Hook wire formats of other agent harnesses, exactly as their documentation specifies.

Each fixture is a verbatim stdin shape (field names and event spellings) from the
harness docs. The guard must recognise the event, find the content under the harness's
field names, apply the protected-path check to the harness's shell tool, and block or
warn through the exit-code contract. Secrets are runtime fakes from tests/helpers.py.
"""
from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
sys.path.insert(0, os.path.dirname(__file__))

from guardlib.compat import SHELL_TOOLS, canonical_event, classify_event, normalise_event  # noqa: E402
import helpers  # noqa: E402
from test_e2e import run_guard  # noqa: E402

OPEN = {"prompt_failure": "open", "pretool_failure": "open"}


# --- Verbatim stdin shapes -------------------------------------------------------
# Field names and event spellings below are copied from each harness's hook reference
# documentation. Harness names appear only as technical labels for a wire format.

# PascalCase snake_case dialect (Claude Code hooks reference; two other harnesses use
# the same keys): hook_event_name, tool_name "Bash", tool_input {command}.
def claude_pre(command, cwd="/proj"):
    return {"session_id": "abc123", "cwd": cwd, "permission_mode": "default",
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command, "description": "run"}, "tool_use_id": "toolu_1"}


# camelCase dialect: sessionId, timestamp, cwd, toolName, toolArgs and NO hook_event_name
# (documented schema of the native preToolUse event).
def copilot_native_pre(command):
    return {"sessionId": "s", "timestamp": 1700000000000, "cwd": "/proj",
            "toolName": "bash", "toolArgs": {"command": command}}


def copilot_native_post(text):
    return {"sessionId": "s", "timestamp": 1700000000000, "cwd": "/proj", "toolName": "bash",
            "toolArgs": {"command": "cat"},
            "toolResult": {"resultType": "success", "textResultForLlm": text}}


def copilot_native_prompt(prompt):
    return {"sessionId": "s", "timestamp": 1700000000000, "cwd": "/proj", "prompt": prompt}


def copilot_alias_post(text):
    return {"hook_event_name": "PostToolUse", "session_id": "s", "timestamp": "2026-01-01T00:00:00Z",
            "cwd": "/proj", "tool_name": "Bash", "tool_input": {"command": "cat"},
            "tool_result": {"result_type": "success", "text_result_for_llm": text}}


def pascal_prompt(prompt):
    # PascalCase prompt event with the snake_case common fields of one CLI harness.
    return {"session_id": "s", "transcript_path": None, "cwd": "/proj", "hook_event_name": "UserPromptSubmit",
            "model": "m", "turn_id": "t", "permission_mode": "default", "prompt": prompt}


# Gemini CLI hooks reference: BeforeTool / AfterTool / BeforeAgent, tool_name
# "run_shell_command", tool_input, tool_response {llmContent}.
def gemini_pre(command):
    return {"session_id": "s", "transcript_path": "/t.json", "cwd": "/proj",
            "hook_event_name": "BeforeTool", "timestamp": "2026-01-01T00:00:00Z",
            "tool_name": "run_shell_command", "tool_input": {"command": command},
            "mcp_context": None, "original_request_name": "run_shell_command"}


def gemini_prompt(prompt):
    return {"session_id": "s", "transcript_path": "/t.json", "cwd": "/proj",
            "hook_event_name": "BeforeAgent", "timestamp": "2026-01-01T00:00:00Z", "prompt": prompt}


def gemini_post(text):
    return {"session_id": "s", "transcript_path": "/t.json", "cwd": "/proj",
            "hook_event_name": "AfterTool", "timestamp": "2026-01-01T00:00:00Z",
            "tool_name": "run_shell_command", "tool_input": {"command": "cat"},
            "tool_response": {"llmContent": text, "returnDisplay": text, "error": None}}


# Snake-case tool-call dialect (an agent whose shell-hook bridge serialises pre_tool_call /
# post_tool_call / pre_llm_call): tool_name "terminal", tool_input, and the other kwargs
# nested under "extra" (user_message for pre_llm_call, result for post_tool_call).
def snake_pre(command):
    return {"hook_event_name": "pre_tool_call", "tool_name": "terminal", "tool_input": {"command": command},
            "session_id": "s", "cwd": "/proj", "profile": "dev",
            "extra": {"tool_call_id": "c", "turn_id": "t", "task_id": "x"}}


def snake_prompt(prompt):
    return {"hook_event_name": "pre_llm_call", "tool_name": None, "tool_input": None,
            "session_id": "s", "cwd": "/proj", "profile": "dev",
            "extra": {"user_message": prompt, "turn_id": "t", "model": "m"}}


def snake_post(text):
    # The post_tool_call kwargs carry result as a JSON string plus duration_ms.
    return {"hook_event_name": "post_tool_call", "tool_name": "terminal", "tool_input": {"command": "cat"},
            "session_id": "s", "cwd": "/proj", "profile": "dev",
            "extra": {"result": json.dumps({"output": text}), "duration_ms": 42}}


# Kiro hooks reference: hook_event_name, cwd, session_id, tool_name "execute_bash",
# tool_input, tool_response {success, result}.
def kiro_pre(command):
    return {"hook_event_name": "PreToolUse", "cwd": "/proj", "session_id": "abc123-def456-789",
            "tool_name": "execute_bash", "tool_input": {"command": command}}


def kiro_prompt(prompt):
    return {"hook_event_name": "UserPromptSubmit", "cwd": "/proj", "session_id": "abc123-def456-789",
            "prompt": prompt}


# Cursor Agents Window hooks reference: camelCase event names in hook_event_name,
# tool_name "Shell", tool_input, tool_output (string).
def cursor_pre(command):
    return {"conversation_id": "c", "generation_id": "g", "model": "m", "model_id": "m",
            "hook_event_name": "preToolUse", "cursor_version": "1.7.2", "workspace_roots": ["/proj"],
            "user_email": None, "transcript_path": None,
            "tool_name": "Shell", "tool_input": {"command": command, "working_directory": "/proj"},
            "tool_use_id": "abc123", "cwd": "/proj"}


def cursor_prompt(prompt):
    return {"conversation_id": "c", "hook_event_name": "beforeSubmitPrompt", "prompt": prompt, "attachments": []}


# Cursor Terminal UI hooks reference: camelCase field names toolName / toolInput /
# hookEventName with a PascalCase event.
def cursor_terminal_pre(command):
    return {"hookEventName": "PreToolUse", "sessionId": "s", "cwd": "/proj", "workspaceRoot": "/proj",
            "toolName": "Shell", "toolInput": {"command": command}}


# Another CLI agent's hooks reference: Claude-shaped keys, shell tool "exec",
# tool_response {success, output, error}.
def devin_pre(command):
    return {"hook_event_name": "PreToolUse", "tool_name": "exec", "tool_input": {"command": command, "shell_id": "main"},
            "session_id": "3f8d1c2a", "prompt_id": "b71e9d40"}


def devin_post(text):
    return {"hook_event_name": "PostToolUse", "tool_name": "exec", "tool_input": {"command": "cat"},
            "tool_response": {"success": True, "output": text, "error": None}}


PRES = {
    "claude": claude_pre, "copilot_native": copilot_native_pre, "gemini": gemini_pre, "snake": snake_pre,
    "kiro": kiro_pre, "cursor": cursor_pre, "cursor_terminal": cursor_terminal_pre, "devin": devin_pre,
}
PROMPTS = {
    "copilot_native": copilot_native_prompt, "copilot_alias": pascal_prompt, "pascal": pascal_prompt,
    "gemini": gemini_prompt, "snake": snake_prompt, "kiro": kiro_prompt, "cursor": cursor_prompt,
}
POSTS = {
    "copilot_native": copilot_native_post, "copilot_alias": copilot_alias_post, "gemini": gemini_post,
    "snake": snake_post, "devin": devin_post,
}


# --- Tests -----------------------------------------------------------------------

class PreToolShapes(unittest.TestCase):
    def assertBlocked(self, event, secret):
        p = run_guard(json.dumps(event))
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("blocked", p.stderr)
        self.assertNotIn(secret[:12], p.stdout + p.stderr)
        self.assertNotIn("Traceback", p.stderr)

    def test_secret_in_tool_args_blocks_for_every_harness(self):
        for harness, make in PRES.items():
            secret = helpers.fake_aws()
            with self.subTest(harness):
                self.assertBlocked(make("echo " + secret), secret)

    def test_clean_tool_args_allow_for_every_harness(self):
        for harness, make in PRES.items():
            with self.subTest(harness):
                p = run_guard(json.dumps(make("ls -la")))
                self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))

    def test_protected_path_in_shell_command_blocks_for_every_harness(self):
        # The protected-path check used to key on tool_name == "Bash" only.
        for harness, make in PRES.items():
            with self.subTest(harness):
                p = run_guard(json.dumps(make("cat /proj/.env")))
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn(".env", p.stderr)
                self.assertNotIn("/proj/.env", p.stderr)

    def test_file_path_key_blocked_for_every_harness(self):
        # Path keys are read from the tool arguments whatever the tool or key is called.
        for harness, make in PRES.items():
            event = make("ls")
            key = "tool_input" if "tool_input" in event else "toolArgs"
            event[key] = {"file_path": "/proj/.env", "content": "x"}
            with self.subTest(harness):
                self.assertEqual(run_guard(json.dumps(event)).returncode, 2)


class PromptShapes(unittest.TestCase):
    def test_secret_in_prompt_blocks_for_every_spelling(self):
        for harness, make in PROMPTS.items():
            secret = helpers.fake_github_token()
            with self.subTest(harness):
                p = run_guard(json.dumps(make("please use " + secret)))
                self.assertEqual(p.returncode, 0)
                out = json.loads(p.stdout)
                self.assertEqual(out["decision"], "block")
                self.assertNotIn(secret.split("= ", 1)[1][:8], p.stdout)

    def test_clean_prompt_allows_for_every_spelling(self):
        for harness, make in PROMPTS.items():
            with self.subTest(harness):
                p = run_guard(json.dumps(make("refactor the parser")))
                self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))


class PostToolShapes(unittest.TestCase):
    def test_secret_in_result_never_exits_2_and_warns(self):
        for harness, make in POSTS.items():
            with self.subTest(harness):
                secret = helpers.fake_aws()
                p = run_guard(json.dumps(make("out\n" + secret)))
                self.assertEqual(p.returncode, 0)
                self.assertIn("systemMessage", json.loads(p.stdout))
                self.assertNotIn(secret[:12], p.stdout + p.stderr)

    def test_clean_result_allows_silently(self):
        for harness, make in POSTS.items():
            with self.subTest(harness):
                self.assertEqual(run_guard(json.dumps(make("all good"))).returncode, 0)


class UnknownEvents(unittest.TestCase):
    def test_unknown_event_name_fails_closed_with_reason(self):
        p = run_guard(json.dumps({"hook_event_name": "SessionStart", "prompt": "x"}))
        self.assertEqual(p.returncode, 2)
        self.assertIn("unrecognised hook event", p.stderr)
        self.assertNotIn("Traceback", p.stderr)

    def test_unknown_event_with_secret_never_echoes_it(self):
        secret = helpers.fake_aws()
        p = run_guard(json.dumps({"hook_event_name": "SomeNewEvent", "tool_name": "Bash",
                                  "tool_input": {"command": "echo " + secret}}))
        self.assertEqual(p.returncode, 2)
        self.assertNotIn(secret[:12], p.stdout + p.stderr)

    def test_unknown_event_allowed_with_warning_when_both_failure_settings_open(self):
        p = run_guard(json.dumps({"hook_event_name": "SessionStart", "prompt": "x"}), **OPEN)
        self.assertEqual(p.returncode, 0)
        self.assertIn("NOT scanned", json.loads(p.stdout)["systemMessage"])

    def test_unknown_event_blocked_when_only_one_failure_setting_open(self):
        p = run_guard(json.dumps({"hook_event_name": "SessionStart", "prompt": "x"}), prompt_failure="open")
        self.assertEqual(p.returncode, 2)
        p = run_guard(json.dumps({"hook_event_name": "SessionStart", "prompt": "x"}), pretool_failure="open")
        self.assertEqual(p.returncode, 2)

    def test_missing_hook_event_name_fails_closed_per_setting(self):
        p = run_guard("{}")
        self.assertEqual(p.returncode, 2)
        self.assertIn("missing hook_event_name", p.stderr)
        p = run_guard("{}", **OPEN)
        self.assertEqual(p.returncode, 0)
        self.assertIn("NOT scanned", json.loads(p.stdout)["systemMessage"])

    def test_non_string_event_name_fails_closed(self):
        p = run_guard(json.dumps({"hook_event_name": 5, "prompt": "x"}))
        self.assertEqual(p.returncode, 2)
        p = run_guard(json.dumps({"hook_event_name": ["PreToolUse"], "tool_name": "Bash", "tool_input": {}}), **OPEN)
        self.assertEqual(p.returncode, 0)

    def test_unlisted_pre_tool_spelling_is_scanned_as_pre_tool(self):
        # Shape rule: "pre" + "tool" -> PreToolUse, so a new spelling still blocks.
        p = run_guard(json.dumps({"hook_event_name": "pre_tool_exec", "tool_name": "Bash",
                                  "tool_input": {"command": "echo " + helpers.fake_aws()}}))
        self.assertEqual(p.returncode, 2)

    def test_unlisted_post_tool_spelling_never_blocks_but_still_warns(self):
        secret = helpers.fake_aws()
        p = run_guard(json.dumps({"hook_event_name": "after_tool_exec", "tool_name": "x",
                                  "tool_response": {"out": secret}}))
        self.assertEqual(p.returncode, 0)
        self.assertIn("systemMessage", json.loads(p.stdout))
        self.assertNotIn(secret[:12], p.stdout)

    def test_unlisted_prompt_spelling_blocks_via_json(self):
        p = run_guard(json.dumps({"hook_event_name": "pre_user_message", "prompt": "use " + helpers.fake_github_token()}))
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["decision"], "block")

    def test_unlisted_prompt_spelling_with_user_message_key_blocks(self):
        p = run_guard(json.dumps({"hook_event_name": "userMessageReceived", "user_message": "use " + helpers.fake_github_token()}))
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["decision"], "block")


class CompatUnitTests(unittest.TestCase):
    def test_normalise_table_and_shape_rule(self):
        cases = {
            "PreToolUse": ("PreToolUse", True), "preToolUse": ("PreToolUse", True),
            "pre_tool_call": ("PreToolUse", True), "PRE-TOOL-USE": ("PreToolUse", True),
            "BeforeTool": ("PreToolUse", True), "beforeTool": ("PreToolUse", True),
            "PostToolUse": ("PostToolUse", True), "postToolUse": ("PostToolUse", True),
            "post_tool_call": ("PostToolUse", True), "AfterTool": ("PostToolUse", True),
            "UserPromptSubmit": ("UserPromptSubmit", True), "userPromptSubmitted": ("UserPromptSubmit", True),
            "pre_llm_call": ("UserPromptSubmit", True), "BeforeAgent": ("UserPromptSubmit", True),
            "beforeSubmitPrompt": ("UserPromptSubmit", True),
            "pre_tool_exec": ("PreToolUse", False), "after_tool_exec": ("PostToolUse", False),
            "pre_user_message": ("UserPromptSubmit", False), "SessionStart": (None, False),
            "Stop": (None, False), "Notification": (None, False),
        }
        for raw, want in cases.items():
            with self.subTest(raw):
                self.assertEqual(normalise_event(raw), want)
        self.assertEqual(normalise_event(None), (None, False))
        self.assertEqual(normalise_event(5), (None, False))

    def test_classify_event_post_wins_over_pre(self):
        self.assertEqual(classify_event("post_pre_tool"), "PostToolUse")

    def test_canonical_event_does_not_override_claude_keys(self):
        ev = claude_pre("ls")
        out = canonical_event(ev)
        self.assertEqual(out, ev)
        self.assertIsNot(out, ev)

    def test_canonical_event_maps_every_spelling(self):
        ev = canonical_event({"sessionId": "s", "toolName": "bash", "toolArgs": {"command": "ls"}})
        self.assertEqual((ev["tool_name"], ev["tool_input"]), ("bash", {"command": "ls"}))
        ev = canonical_event({"hook_event_name": "PostToolUse", "tool_result": {"text": "x"}})
        self.assertEqual(ev["tool_response"], {"text": "x"})
        ev = canonical_event({"hook_event_name": "postToolUse", "toolResult": {"textResultForLlm": "x"}})
        self.assertEqual(ev["tool_response"], {"textResultForLlm": "x"})
        ev = canonical_event({"hook_event_name": "postToolUse", "tool_output": "x"})
        self.assertEqual(ev["tool_response"], "x")
        ev = canonical_event({"hook_event_name": "pre_llm_call", "extra": {"user_message": "hi"}})
        self.assertEqual(ev["prompt"], "hi")
        ev = canonical_event({"hook_event_name": "PreToolUse", "tool_input": '{"command": "ls"}'})
        self.assertEqual(ev["tool_input"], {"command": "ls"})

    def test_canonical_event_leaves_input_untouched(self):
        ev = {"toolArgs": {"command": "ls"}}
        canonical_event(ev)
        self.assertEqual(ev, {"toolArgs": {"command": "ls"}})

    def test_shell_tool_aliases(self):
        for name in ("Bash", "PowerShell", "bash", "powershell", "Shell", "run_shell_command",
                     "execute_bash", "execute_pwsh", "terminal", "exec"):
            self.assertIn(name, SHELL_TOOLS)
        for name in ("Read", "Write", "Grep", "task", "mcp__x__y", "", None, 5):
            self.assertNotIn(name, SHELL_TOOLS)


if __name__ == "__main__":
    unittest.main()
