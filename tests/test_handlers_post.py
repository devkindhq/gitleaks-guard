from __future__ import annotations

import json
import os
import sys
import unittest
from dataclasses import replace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
sys.path.insert(0, os.path.dirname(__file__))

from guardlib.handlers import handle_posttool  # noqa: E402
from guardlib.scan import ScanError  # noqa: E402
from guardlib.settings import Settings  # noqa: E402
import helpers  # noqa: E402

BASH_KEYS = {"stdout", "stderr", "interrupted", "isImage"}


def post_event(response) -> dict:
    return {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {}, "tool_response": response}


def bash_response(stdout: str, stderr: str = "") -> dict:
    return {"stdout": stdout, "stderr": stderr, "interrupted": True, "isImage": False}


class PostHandlerTests(unittest.TestCase):
    def setUp(self):
        self.s = Settings()

    def assertNoSecret(self, result, secret):
        for text in (result.stdout, result.stderr):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret[:8], text)

    def test_bash_output_with_secret_is_redacted(self):
        line = helpers.fake_github_token()
        secret = line.split("= ", 1)[1]
        r = handle_posttool(post_event(bash_response("out\n" + line, "err")), self.s)
        self.assertEqual(r.exit_code, 0)
        self.assertNoSecret(r, secret)
        out = json.loads(r.stdout)
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso["hookEventName"], "PostToolUse")
        upd = hso["updatedToolOutput"]
        self.assertEqual(set(upd), BASH_KEYS)
        self.assertIn("redacted", upd["stdout"])
        self.assertIn("github-pat", upd["stdout"])
        self.assertEqual(upd["stderr"], "")
        self.assertIs(upd["interrupted"], True)
        self.assertIs(upd["isImage"], False)
        self.assertIn("line", hso["additionalContext"])

    def test_extra_keys_bash_response_is_redacted_with_four_keys(self):
        line = helpers.fake_github_token()
        secret = line.split("= ", 1)[1]
        resp = bash_response(line)
        resp["returnCodeInterpretation"] = line
        r = handle_posttool(post_event(resp), self.s)
        self.assertNoSecret(r, secret)
        upd = json.loads(r.stdout)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(set(upd), BASH_KEYS)

    def test_secret_in_interrupted_does_not_leak(self):
        line = helpers.fake_github_token()
        secret = line.split("= ", 1)[1]
        resp = {"stdout": "x", "stderr": "", "interrupted": line, "isImage": line}
        r = handle_posttool(post_event(resp), self.s)
        self.assertNoSecret(r, secret)
        upd = json.loads(r.stdout)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual((upd["interrupted"], upd["isImage"]), (False, False))

    def test_secret_in_stderr_only_is_redacted(self):
        line = helpers.fake_github_token()
        secret = line.split("= ", 1)[1]
        r = handle_posttool(post_event(bash_response("fine", line)), self.s)
        self.assertNoSecret(r, secret)
        upd = json.loads(r.stdout)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(set(upd), BASH_KEYS)

    def test_unknown_shape_falls_back_to_warn(self):
        line = helpers.fake_github_token()
        secret = line.split("= ", 1)[1]
        r = handle_posttool(post_event({"content": [{"type": "text", "text": line}]}), self.s)
        self.assertEqual(r.exit_code, 0)
        self.assertNoSecret(r, secret)
        hso = json.loads(r.stdout)["hookSpecificOutput"]
        self.assertNotIn("updatedToolOutput", hso)
        self.assertIn("github-pat", hso["additionalContext"])

    def test_string_response_falls_back_to_warn(self):
        r = handle_posttool(post_event(helpers.fake_aws()), self.s)
        hso = json.loads(r.stdout)["hookSpecificOutput"]
        self.assertNotIn("updatedToolOutput", hso)
        self.assertEqual(r.exit_code, 0)

    def test_clean_output_allows_silently(self):
        r = handle_posttool(post_event(bash_response("hello world")), self.s)
        self.assertEqual((r.exit_code, r.stdout, r.stderr), (0, "", ""))

    def test_mode_off_skips_scan(self):
        s = replace(self.s, posttool_mode="off")
        with mock.patch("guardlib.handlers.scan_text", side_effect=AssertionError("scanned")):
            r = handle_posttool(post_event(bash_response(helpers.fake_github_token())), s)
        self.assertEqual((r.exit_code, r.stdout, r.stderr), (0, "", ""))

    def test_mode_warn_does_not_redact_bash(self):
        line = helpers.fake_github_token()
        secret = line.split("= ", 1)[1]
        r = handle_posttool(post_event(bash_response(line)), replace(self.s, posttool_mode="warn"))
        self.assertNoSecret(r, secret)
        hso = json.loads(r.stdout)["hookSpecificOutput"]
        self.assertNotIn("updatedToolOutput", hso)
        self.assertIn("additionalContext", hso)

    def test_posttool_scan_error_open_allows_with_warning(self):
        err = ScanError("timeout", "SENSITIVE-DETAIL")
        with mock.patch("guardlib.handlers.scan_text", side_effect=err):
            r = handle_posttool(post_event(bash_response("x")), self.s)
        self.assertEqual(r.exit_code, 0)
        self.assertNotIn("SENSITIVE-DETAIL", r.stdout + r.stderr)
        hso = json.loads(r.stdout)["hookSpecificOutput"]
        self.assertNotIn("updatedToolOutput", hso)
        self.assertIn("NOT scanned", hso["additionalContext"])
        self.assertIn("posttool_failure", hso["additionalContext"])

    def test_posttool_scan_error_closed_withholds_bash_but_never_exit_2(self):
        err = ScanError("missing", "SENSITIVE-DETAIL")
        s = replace(self.s, posttool_failure="closed")
        with mock.patch("guardlib.handlers.scan_text", side_effect=err):
            r = handle_posttool(post_event(bash_response("raw output")), s)
            r2 = handle_posttool(post_event({"other": "raw"}), s)
        self.assertEqual((r.exit_code, r2.exit_code), (0, 0))
        upd = json.loads(r.stdout)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(set(upd), BASH_KEYS)
        self.assertNotIn("raw output", r.stdout)
        self.assertNotIn("updatedToolOutput", json.loads(r2.stdout)["hookSpecificOutput"])

    def test_posttool_oversize_uses_oversize_failure(self):
        err = ScanError("oversize")
        with mock.patch("guardlib.handlers.scan_text", side_effect=err):
            closed = handle_posttool(post_event(bash_response("raw output")),
                                     replace(self.s, posttool_failure="open", oversize_failure="closed"))
            opened = handle_posttool(post_event(bash_response("raw output")),
                                     replace(self.s, posttool_failure="closed", oversize_failure="open"))
        self.assertIn("updatedToolOutput", json.loads(closed.stdout)["hookSpecificOutput"])
        self.assertNotIn("raw output", closed.stdout)
        self.assertNotIn("updatedToolOutput", json.loads(opened.stdout)["hookSpecificOutput"])
        self.assertEqual((closed.exit_code, opened.exit_code), (0, 0))

    def test_posttool_never_exit_2(self):
        line = helpers.fake_github_token()
        for mode in ("redact", "warn", "off"):
            for failure in ("open", "closed"):
                s = replace(self.s, posttool_mode=mode, posttool_failure=failure)
                for resp in (bash_response(line), {"a": line}, line, None):
                    self.assertEqual(handle_posttool(post_event(resp), s).exit_code, 0)
                with mock.patch("guardlib.handlers.scan_text", side_effect=ScanError("timeout", "")):
                    self.assertEqual(handle_posttool(post_event(bash_response("x")), s).exit_code, 0)


if __name__ == "__main__":
    unittest.main()
