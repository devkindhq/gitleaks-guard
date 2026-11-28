from __future__ import annotations

import os
import subprocess
import sys
import unittest
from dataclasses import replace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
sys.path.insert(0, os.path.dirname(__file__))

from guardlib.scan import SHIPPED_CONFIG as SHIPPED  # noqa: E402
from guardlib.scan import Finding, ScanError, scan_text  # noqa: E402
from guardlib.settings import Settings  # noqa: E402
import helpers  # noqa: E402


def secret_part(line: str) -> str:
    """The random secret portion of a helper line."""
    if "://" in line:
        return line.split("://", 1)[1].split(":", 1)[1].split("@", 1)[0]
    if '"' in line:
        return line.split('"')[1]
    return line.split("= ", 1)[1]


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.s = Settings()

    def test_detects_aws_key(self):
        f = scan_text(helpers.fake_aws(), self.s)
        self.assertTrue(f)
        self.assertTrue(any("aws" in x.rule_id for x in f))

    def test_detects_github_token(self):
        self.assertTrue(scan_text(helpers.fake_github_token(), self.s))

    def test_detects_generic_key(self):
        self.assertTrue(scan_text(helpers.fake_generic_key(), self.s))

    def test_detects_db_url_with_password(self):
        f = scan_text(helpers.fake_db_url(), self.s)
        self.assertTrue(f)

    def test_clean_text_returns_empty(self):
        self.assertEqual(scan_text("hello world, nothing secret here\n", self.s), [])

    def test_finding_never_contains_secret(self):
        for make in (helpers.fake_aws, helpers.fake_github_token,
                     helpers.fake_db_url, helpers.fake_generic_key):
            text = make()
            f = scan_text(text, self.s)
            self.assertTrue(f)
            self.assertNotIn(secret_part(text), repr(f))
            self.assertIsInstance(f[0], Finding)
            self.assertEqual(set(f[0].__dataclass_fields__), {"rule_id", "line", "column"})

    def test_finding_positions(self):
        f = scan_text("line one\n" + helpers.fake_github_token(), self.s)
        self.assertEqual(f[0].line, 2)
        self.assertGreaterEqual(f[0].column, 1)

    def test_lone_surrogate_still_detects_and_leaks_nothing(self):
        token = helpers.fake_github_token()
        text = "prompt " + chr(0xD800) + " " + token
        f = scan_text(text, self.s)
        self.assertTrue(f)
        self.assertNotIn(secret_part(token), repr(f))

    def test_blank_text_skips_gitleaks(self):
        with mock.patch("subprocess.run") as run:
            self.assertEqual(scan_text("  \n\t ", self.s), [])
            run.assert_not_called()

    def test_missing_binary_raises_missing(self):
        s = replace(self.s, gitleaks_path="/nonexistent/gitleaks-xyz")
        with self.assertRaises(ScanError) as cm:
            scan_text("some text", s)
        self.assertEqual(cm.exception.kind, "missing")

    def test_timeout_raises_timeout(self):
        text = "private-text-marker"
        s = replace(self.s, scan_timeout_seconds=0.001)
        with mock.patch("subprocess.run",
                        side_effect=subprocess.TimeoutExpired(["gitleaks"], 0.001)):
            with self.assertRaises(ScanError) as cm:
                scan_text(text, s)
        self.assertEqual(cm.exception.kind, "timeout")
        self.assertNotIn(text, str(cm.exception))

    def test_oversize_raises_oversize_without_spawning(self):
        s = replace(self.s, max_input_megabytes=0.001)
        with mock.patch("subprocess.run") as run:
            with self.assertRaises(ScanError) as cm:
                scan_text("a" * 2000, s)
            run.assert_not_called()
        self.assertEqual(cm.exception.kind, "oversize")

    def test_nonstandard_exit_raises_error(self):
        bad = subprocess.CompletedProcess([], 2, stdout=b"", stderr=b"boom")
        with mock.patch("subprocess.run", return_value=bad):
            with self.assertRaises(ScanError) as cm:
                scan_text("some text", self.s)
        self.assertEqual(cm.exception.kind, "error")

    def test_unparsable_report_raises_error(self):
        bad = subprocess.CompletedProcess([], 1, stdout=b"not json", stderr=b"")
        with mock.patch("subprocess.run", return_value=bad):
            with self.assertRaises(ScanError) as cm:
                scan_text("some text", self.s)
        self.assertEqual(cm.exception.kind, "error")

    def test_allow_regex_suppresses_finding(self):
        text = helpers.fake_github_token()
        self.assertTrue(scan_text(text, self.s))
        s = replace(self.s, allow_regexes=("ghp_[A-Za-z0-9]{36}",))
        self.assertEqual(scan_text(text, s), [])

    def test_allow_regex_leaves_temp_nothing_behind(self):
        import tempfile
        def ours():
            return {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("gitleaks-guard-")}
        before = ours()
        s = replace(self.s, allow_regexes=("zzz",))
        scan_text("hello", s)
        self.assertEqual(ours() - before, set())

    def test_gitleaks_allow_comment_is_not_honoured(self):
        text = helpers.fake_github_token() + "  # gitleaks:allow"
        self.assertTrue(scan_text(text, self.s))

    def test_gitleaksignore_in_cwd_does_not_suppress(self):
        import tempfile
        text = helpers.fake_github_token()
        self.assertTrue(scan_text(text, self.s))
        old = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, ".gitleaksignore"), "w") as fh:
                fh.write(":github-pat:1\n:generic-api-key:1\n")
            os.chdir(tmp)
            try:
                found = scan_text(text, self.s)
            finally:
                os.chdir(old)
        self.assertTrue(found)

    def test_relative_config_file_resolves_against_original_cwd(self):
        old = os.getcwd()
        rel = os.path.relpath(SHIPPED, old)
        s = replace(self.s, config_file=rel)
        self.assertTrue(scan_text(helpers.fake_github_token(), s))

    def test_enable_rule_restricts(self):
        s = replace(self.s, enable_rules=("aws-access-token",))
        self.assertEqual(scan_text(helpers.fake_github_token(), s), [])
        self.assertTrue(scan_text(helpers.fake_aws(), s))


if __name__ == "__main__":
    unittest.main()
