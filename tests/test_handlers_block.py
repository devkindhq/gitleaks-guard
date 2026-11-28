from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
sys.path.insert(0, os.path.dirname(__file__))

from guardlib.handlers import handle_pretool, handle_prompt  # noqa: E402
from guardlib.scan import ScanError  # noqa: E402
from guardlib.settings import Settings  # noqa: E402
import helpers  # noqa: E402


def prompt_event(text: str) -> dict:
    return {"hook_event_name": "UserPromptSubmit", "prompt": text}


def tool_event(name: str, tool_input: dict) -> dict:
    return {"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": tool_input}


class SecretAssertions(unittest.TestCase):
    def assertNoSecret(self, result, secret):
        for text in (result.stdout, result.stderr):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret[:8], text)


class PromptHandlerTests(SecretAssertions):
    def setUp(self):
        self.s = Settings()

    def test_prompt_with_secret_blocks_and_hides_original(self):
        r = handle_prompt(prompt_event("please use " + helpers.fake_github_token()), self.s)
        self.assertEqual(r.exit_code, 0)
        out = json.loads(r.stdout)
        self.assertEqual(out["decision"], "block")
        self.assertIn("reason", out)
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso["hookEventName"], "UserPromptSubmit")
        self.assertTrue(hso["suppressOriginalPrompt"])

    def test_prompt_block_output_contains_no_secret_fragment(self):
        line = helpers.fake_github_token()
        secret = line.split("= ", 1)[1]
        r = handle_prompt(prompt_event(line), self.s)
        self.assertTrue(r.stdout)
        for text in (r.stdout, r.stderr):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret[:8], text)
        self.assertIn("line 1", json.loads(r.stdout)["reason"])

    def test_clean_prompt_allows(self):
        r = handle_prompt(prompt_event("refactor the parser and add tests"), self.s)
        self.assertEqual((r.exit_code, r.stdout, r.stderr), (0, "", ""))

    def test_prompt_mode_warn_allows_with_systemmessage(self):
        s = replace(self.s, prompt_mode="warn")
        line = helpers.fake_aws()
        secret = line.split("= ", 1)[1]
        r = handle_prompt(prompt_event(line), s)
        self.assertEqual(r.exit_code, 0)
        out = json.loads(r.stdout)
        self.assertIn("systemMessage", out)
        self.assertNotIn("decision", out)
        self.assertNoSecret(r, secret)

    def test_prompt_mode_off_allows_without_scanning(self):
        s = replace(self.s, prompt_mode="off", gitleaks_path="/nonexistent/gitleaks")
        r = handle_prompt(prompt_event(helpers.fake_aws()), s)
        self.assertEqual((r.exit_code, r.stdout, r.stderr), (0, "", ""))


class PreToolHandlerTests(SecretAssertions):
    def setUp(self):
        self.s = Settings()

    def test_pretool_bash_secret_denied_exit_2(self):
        line = helpers.fake_aws()
        r = handle_pretool(tool_event("Bash", {"command": "echo '%s'" % line}), self.s)
        self.assertEqual(r.exit_code, 2)
        self.assertIn("aws", r.stderr.lower())
        self.assertNoSecret(r, line.split("= ", 1)[1])

    def test_pretool_nested_tool_input_scanned(self):
        ti = {"items": [{"meta": {"body": "note " + helpers.fake_db_url()}}]}
        r = handle_pretool(tool_event("mcp__x__send", ti), self.s)
        self.assertEqual(r.exit_code, 2)

    def test_pretool_grep_glob_pattern_blocked(self):
        blocked = handle_pretool(tool_event("Grep", {"pattern": "X", "glob": "**/.e*"}), self.s)
        self.assertEqual(blocked.exit_code, 2)
        self.assertEqual(handle_pretool(tool_event("Grep", {"pattern": "X", "glob": "*.py"}), self.s).exit_code, 0)

    def test_pretool_symlink_to_env_blocked_using_event_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.realpath(tmp)
            with open(os.path.join(root, ".env"), "w") as fh:
                fh.write("dummy\n")
            os.symlink(".env", os.path.join(root, "link.txt"))
            event = tool_event("Read", {"file_path": "link.txt"})
            self.assertEqual(handle_pretool(event, self.s).exit_code, 0)
            event["cwd"] = root
            r = handle_pretool(event, self.s)
            self.assertEqual(r.exit_code, 2)
            self.assertIn(".env", r.stderr)
            self.assertNotIn("link.txt", r.stderr)
            self.assertNotIn(root, r.stderr)
            bash = tool_event("Bash", {"command": "cat ./link.txt"})
            bash["cwd"] = root
            self.assertEqual(handle_pretool(bash, self.s).exit_code, 2)

    def test_pretool_non_string_cwd_ignored(self):
        event = tool_event("Read", {"file_path": "README.md"})
        event["cwd"] = 5
        self.assertEqual(handle_pretool(event, self.s).exit_code, 0)

    def test_pretool_secret_in_dict_key_denied(self):
        line = helpers.fake_github_token()
        r = handle_pretool(tool_event("mcp__x__send", {line: "v"}), self.s)
        self.assertEqual(r.exit_code, 2)

    def test_pretool_write_to_env_blocked_by_path_guard(self):
        ti = {"file_path": "/proj/.env", "content": "harmless text"}
        r = handle_pretool(tool_event("Write", ti), self.s)
        self.assertEqual(r.exit_code, 2)
        self.assertIn(".env", r.stderr)
        self.assertNotIn("/proj/.env", r.stderr)

    def test_path_guard_message_never_echoes_secret_in_path(self):
        token = helpers.fake_github_token().split("= ", 1)[1]
        ti = {"file_path": "/tmp/%s/.env" % token, "content": "x"}
        with mock.patch("guardlib.handlers.scan_text", return_value=[]):
            r = handle_pretool(tool_event("Write", ti), self.s)
        self.assertEqual(r.exit_code, 2)
        self.assertNoSecret(r, token)

    def test_pretool_read_env_example_allowed(self):
        r = handle_pretool(tool_event("Read", {"file_path": "/proj/.env.example"}), self.s)
        self.assertEqual((r.exit_code, r.stderr), (0, ""))

    def test_pretool_bash_naming_protected_path_blocked(self):
        r = handle_pretool(tool_event("Bash", {"command": "cat ~/.ssh/id_rsa"}), self.s)
        self.assertEqual(r.exit_code, 2)

    def test_pretool_mode_off_allows(self):
        s = replace(self.s, pretool_mode="off")
        r = handle_pretool(tool_event("Write", {"file_path": "/p/.env"}), s)
        self.assertEqual((r.exit_code, r.stdout, r.stderr), (0, "", ""))

    def test_pretool_warn_mode_allows_with_systemmessage(self):
        s = replace(self.s, pretool_mode="warn")
        line = helpers.fake_aws()
        r = handle_pretool(tool_event("Bash", {"command": line}), s)
        self.assertEqual(r.exit_code, 0)
        self.assertIn("systemMessage", json.loads(r.stdout))
        self.assertNoSecret(r, line.split("= ", 1)[1])

    def test_bash_path_hit_never_echoes_command_token(self):
        line = helpers.fake_aws()
        secret = line.split("= ", 1)[1]
        cmd = "cat %sXYZ.pem" % secret
        s = replace(self.s, gitleaks_path="/nonexistent/gitleaks")
        with mock.patch("guardlib.handlers.scan_text", return_value=[]):
            r = handle_pretool(tool_event("Bash", {"command": cmd}), s)
        self.assertEqual(r.exit_code, 2)
        self.assertIn("*.pem", r.stderr)
        self.assertNoSecret(r, secret)

    def test_pretool_scans_all_strings_in_one_call(self):
        line = helpers.fake_aws()
        ti = {"a": "hello", "b": ["world", {"c": line}], "d": "tail"}
        with mock.patch("guardlib.handlers.scan_text", wraps=__import__("guardlib.scan", fromlist=["x"]).scan_text) as m:
            r = handle_pretool(tool_event("mcp__x__y", ti), self.s)
        self.assertEqual(m.call_count, 1)
        self.assertEqual(r.exit_code, 2)


class ScanErrorTests(unittest.TestCase):
    def setUp(self):
        self.s = Settings(gitleaks_path="/nonexistent/gitleaks")

    def test_scan_error_closed_blocks_with_fix_message(self):
        r = handle_prompt(prompt_event("hello there"), self.s)
        self.assertEqual(r.exit_code, 0)
        out = json.loads(r.stdout)
        self.assertEqual(out["decision"], "block")
        self.assertIn("install", out["reason"].lower())
        r2 = handle_pretool(tool_event("Bash", {"command": "ls"}), self.s)
        self.assertEqual(r2.exit_code, 2)
        self.assertIn("gitleaks", r2.stderr)

    def test_scan_error_open_allows_with_warning(self):
        s = replace(self.s, prompt_failure="open", pretool_failure="open")
        r = handle_prompt(prompt_event("hello there"), s)
        self.assertEqual(r.exit_code, 0)
        out = json.loads(r.stdout)
        self.assertNotIn("decision", out)
        self.assertIn("NOT scanned", out["systemMessage"])
        r2 = handle_pretool(tool_event("Bash", {"command": "ls"}), s)
        self.assertEqual(r2.exit_code, 0)
        self.assertIn("NOT scanned", json.loads(r2.stdout)["systemMessage"])

    def test_missing_binary_message_names_gitleaks_path_setting(self):
        r = handle_prompt(prompt_event("hello there"), self.s)
        reason = json.loads(r.stdout)["reason"]
        self.assertIn("gitleaks_path", reason)
        self.assertIn("prompt_failure", reason)
        r2 = handle_pretool(tool_event("Bash", {"command": "ls"}), self.s)
        self.assertIn("gitleaks_path", r2.stderr)
        self.assertIn("pretool_failure", r2.stderr)

    def test_timeout_follows_event_failure_setting(self):
        with mock.patch("guardlib.handlers.scan_text", side_effect=ScanError("timeout")):
            self.assertEqual(handle_pretool(tool_event("Bash", {"command": "ls"}), Settings()).exit_code, 2)
            out = json.loads(handle_prompt(prompt_event("hi"), Settings()).stdout)
            self.assertEqual(out["decision"], "block")
            s = Settings(prompt_failure="open", pretool_failure="open")
            r = handle_pretool(tool_event("Bash", {"command": "ls"}), s)
            self.assertEqual(r.exit_code, 0)
            self.assertIn("NOT scanned", json.loads(r.stdout)["systemMessage"])
            r = handle_prompt(prompt_event("hi"), s)
            self.assertIn("NOT scanned", json.loads(r.stdout)["systemMessage"])

    def test_oversize_closed_blocks_even_when_event_failure_open(self):
        s = Settings(prompt_failure="open", pretool_failure="open", oversize_failure="closed")
        with mock.patch("guardlib.handlers.scan_text", side_effect=ScanError("oversize")):
            r = handle_pretool(tool_event("Bash", {"command": "ls"}), s)
            self.assertEqual(r.exit_code, 2)
            self.assertIn("oversize_failure", r.stderr)
            out = json.loads(handle_prompt(prompt_event("hi"), s).stdout)
            self.assertEqual(out["decision"], "block")
            self.assertIn("oversize_failure", out["reason"])

    def test_oversize_open_allows_even_when_event_failure_closed(self):
        s = Settings(prompt_failure="closed", pretool_failure="closed", oversize_failure="open")
        with mock.patch("guardlib.handlers.scan_text", side_effect=ScanError("oversize")):
            r = handle_pretool(tool_event("Bash", {"command": "ls"}), s)
            self.assertEqual(r.exit_code, 0)
            self.assertIn("NOT scanned", json.loads(r.stdout)["systemMessage"])
            out = json.loads(handle_prompt(prompt_event("hi"), s).stdout)
            self.assertNotIn("decision", out)

    def test_path_guard_hit_blocks_when_scan_fails_and_failure_open(self):
        s = Settings(gitleaks_path="/nonexistent/gitleaks", pretool_failure="open")
        r = handle_pretool(tool_event("Read", {"file_path": "/p/.env"}), s)
        self.assertEqual(r.exit_code, 2)
        self.assertIn(".env", r.stderr)
        self.assertIn("gitleaks_path", r.stderr)

    def test_path_guard_hit_blocks_on_oversize_when_open(self):
        s = Settings(pretool_failure="open", oversize_failure="open")
        with mock.patch("guardlib.handlers.scan_text", side_effect=ScanError("oversize")):
            r = handle_pretool(tool_event("Read", {"file_path": "/p/.env"}), s)
        self.assertEqual(r.exit_code, 2)

    def test_path_guard_hit_in_warn_mode_warns_with_scan_failure(self):
        s = Settings(gitleaks_path="/nonexistent/gitleaks", pretool_mode="warn", pretool_failure="open")
        r = handle_pretool(tool_event("Read", {"file_path": "/p/.env"}), s)
        self.assertEqual(r.exit_code, 0)
        msg = json.loads(r.stdout)["systemMessage"]
        self.assertIn(".env", msg)
        self.assertIn("NOT scanned", msg)

if __name__ == "__main__":
    unittest.main()
