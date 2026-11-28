from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from guardlib.paths import bash_command_hits, match_protected  # noqa: E402
from guardlib.settings import load_settings  # noqa: E402


class PathsTests(unittest.TestCase):
    def setUp(self):
        self.settings = load_settings({})

    def test_env_file_blocked(self):
        self.assertEqual(match_protected("/home/x/project/.env.local", self.settings), ".env.*")
        self.assertEqual(match_protected("/home/x/project/.env", self.settings), ".env")

    def test_env_example_allowed(self):
        self.assertIsNone(match_protected("/home/x/project/.env.example", self.settings))

    def test_pem_and_key_blocked(self):
        self.assertEqual(match_protected("/srv/certs/server.pem", self.settings), "*.pem")
        self.assertEqual(match_protected("deploy.key", self.settings), "*.key")

    def test_ssh_dir_blocked_with_tilde(self):
        self.assertEqual(match_protected("~/.ssh/id_rsa", self.settings), "~/.ssh/*")
        expanded = os.path.expanduser("~/.ssh/id_rsa")
        self.assertEqual(match_protected(expanded, self.settings), "~/.ssh/*")

    def test_unrelated_path_allowed(self):
        self.assertIsNone(match_protected("/home/x/project/README.md", self.settings))

    def test_case_insensitive(self):
        self.assertEqual(match_protected("/home/x/CERT.PEM", self.settings), "*.pem")
        self.assertEqual(match_protected("/p/.ENV", self.settings), ".env")
        self.assertIsNone(match_protected("/p/.ENV.EXAMPLE", self.settings))

    def test_bash_cat_env_hits(self):
        self.assertEqual(bash_command_hits("cat .env", self.settings), [".env"])
        self.assertEqual(bash_command_hits("cat .env>out", self.settings), [".env"])
        self.assertEqual(bash_command_hits("cat < .env", self.settings), [".env"])
        self.assertEqual(bash_command_hits("cat '/a/b/.env.local'", self.settings), ["/a/b/.env.local"])
        self.assertEqual(bash_command_hits("cat .env; cat .env", self.settings), [".env"])

    def test_bash_cat_env_example_no_hit(self):
        self.assertEqual(bash_command_hits("cat .env.example", self.settings), [])

    def test_bash_plain_command_no_hit(self):
        self.assertEqual(bash_command_hits("ls -la", self.settings), [])
        self.assertEqual(bash_command_hits("git status", self.settings), [])

    def test_bash_unbalanced_quote_falls_back(self):
        self.assertEqual(bash_command_hits("cat .env 'oops", self.settings), [".env"])


if __name__ == "__main__":
    unittest.main()
