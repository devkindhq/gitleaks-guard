from __future__ import annotations

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from guardlib.paths import bash_command_hits, glob_could_match_protected, match_protected  # noqa: E402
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

class ResolvedPathTests(unittest.TestCase):
    def setUp(self):
        self.settings = load_settings({})
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.realpath(self.tmp.name)
        with open(os.path.join(self.root, ".env"), "w") as fh:
            fh.write("dummy\n")
        with open(os.path.join(self.root, ".env.example"), "w") as fh:
            fh.write("dummy\n")
        os.symlink(os.path.join(self.root, ".env"), os.path.join(self.root, "notes.txt"))
        os.symlink(".env", os.path.join(self.root, "rel-link.txt"))
        os.symlink(".env", os.path.join(self.root, "sneaky.env.example"))

    def test_absolute_symlink_to_env_blocked(self):
        path = os.path.join(self.root, "notes.txt")
        self.assertEqual(match_protected(path, self.settings), ".env")

    def test_relative_symlink_blocked_with_cwd(self):
        self.assertEqual(match_protected("rel-link.txt", self.settings, cwd=self.root), ".env")

    def test_relative_symlink_not_joined_without_cwd(self):
        self.assertIsNone(match_protected("rel-link.txt", self.settings))

    def test_dotdot_normalised(self):
        sub = os.path.join(self.root, "sub")
        os.mkdir(sub)
        self.assertEqual(match_protected("../notes.txt", self.settings, cwd=sub), ".env")

    def test_allowlisted_name_resolving_to_protected_is_blocked(self):
        path = os.path.join(self.root, "sneaky.env.example")
        self.assertEqual(match_protected(path, self.settings), ".env")

    def test_plain_allowlisted_file_still_allowed(self):
        path = os.path.join(self.root, ".env.example")
        self.assertIsNone(match_protected(path, self.settings, cwd=self.root))

    def test_bash_symlink_token_hit_with_cwd(self):
        self.assertEqual(bash_command_hits("cat ./rel-link.txt", self.settings, cwd=self.root), ["./rel-link.txt"])
        self.assertEqual(bash_command_hits("cat ./rel-link.txt", self.settings), [])

    def test_bash_bare_symlink_token_hit_when_it_exists(self):
        self.assertEqual(bash_command_hits("cat rel-link.txt", self.settings, cwd=self.root), ["rel-link.txt"])
        self.assertEqual(bash_command_hits("cat rel-link.txt", self.settings), [])

    def test_bash_nonexistent_bare_word_not_hit(self):
        self.assertEqual(bash_command_hits("cat nothere.txt ls -la", self.settings, cwd=self.root), [])

    def test_bash_cwd_inside_protected_tree_no_overblocking(self):
        # ~/.ssh/* is a protected glob, so the fixture needs a cwd that resolves under
        # HOME/.ssh for id_rsa (no extension) to match -- a plain tempdir won't do.
        fake_home = os.path.join(self.root, "fakehome")
        ssh = os.path.join(fake_home, ".ssh")
        os.makedirs(ssh)
        for name in ("id_rsa", "key.pem", ".env"):
            with open(os.path.join(ssh, name), "w") as fh:
                fh.write("dummy\n")
        with mock.patch.dict(os.environ, {"HOME": fake_home}):
            self.assertEqual(bash_command_hits("ls -la git status echo hi", self.settings, cwd=ssh), [])
            self.assertEqual(bash_command_hits("cat .env", self.settings, cwd=ssh), [".env"])
            self.assertEqual(bash_command_hits("cat ./key.pem", self.settings, cwd=ssh), ["./key.pem"])
            self.assertEqual(bash_command_hits("cat ./id_rsa", self.settings, cwd=ssh), ["./id_rsa"])

    def test_glob_could_match_protected(self):
        for glob in ("**/.e*", "*.{pem,key}", ".env*", ".ENV*", "~/.ssh/*", "**/*.pem"):
            self.assertTrue(glob_could_match_protected(glob, self.settings), glob)
        for glob in ("*.py", "**/*.md", "src/**/*.{js,ts}", "*", "**/*"):
            self.assertFalse(glob_could_match_protected(glob, self.settings), glob)

    def test_nul_byte_does_not_raise(self):
        self.assertIsNone(match_protected("a\x00b", self.settings, cwd=self.root))


if __name__ == "__main__":
    unittest.main()
