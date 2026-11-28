from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from guardlib.extract import iter_strings, response_text, tool_globs, tool_paths  # noqa: E402


class ExtractTests(unittest.TestCase):
    def test_iter_strings_nested_lists_and_dicts(self):
        value = {"a": "one", "b": ["two", {"c": "three"}], "d": ("four",), "e": {"five"}}
        self.assertEqual(sorted(iter_strings(value)),
                         ["a", "b", "c", "d", "e", "five", "four", "one", "three", "two"])

    def test_iter_strings_yields_dict_keys_then_values(self):
        self.assertEqual(list(iter_strings({"secretkey": "v"})), ["secretkey", "v"])
        self.assertEqual(list(iter_strings({"a": {"b": "c"}, "d": ["e"]})), ["a", "b", "c", "d", "e"])

    def test_iter_strings_skips_non_string_keys(self):
        self.assertEqual(list(iter_strings({1: "v", None: "w"})), ["v", "w"])

    def test_iter_strings_ignores_numbers_none_bool(self):
        self.assertEqual(list(iter_strings([1, 2.5, None, True, False, "x"])), ["x"])

    def test_iter_strings_deep_nesting_no_recursion_error(self):
        value: object = "deep"
        for _ in range(5000):
            value = [value]
        self.assertEqual(list(iter_strings(value)), ["deep"])

    def test_tool_paths_reads_known_keys(self):
        tool_input = {"file_path": "/a", "path": "/b", "notebook_path": "/c", "other": "/d"}
        self.assertEqual(sorted(tool_paths(tool_input)), ["/a", "/b", "/c"])

    def test_tool_paths_real_claude_code_shapes(self):
        # tool_input keys recorded live on Claude Code 2.1.332.
        self.assertEqual(tool_paths({"file_path": "/w/a.txt", "content": "x"}), ["/w/a.txt"])  # Write
        self.assertEqual(tool_paths({"file_path": "/w/a.txt", "old_string": "a", "new_string": "b",
                                     "replace_all": False}), ["/w/a.txt"])  # Edit
        self.assertEqual(tool_paths({"file_path": "/w/.env"}), ["/w/.env"])  # Read
        self.assertEqual(tool_paths({"pattern": "*.txt", "path": "/w"}), ["/w"])  # Glob
        self.assertEqual(tool_paths({"command": "ls", "description": "d"}), [])  # Bash

    def test_tool_paths_grep_glob_key(self):
        # Grep tool_input shape: pattern, path, glob.
        self.assertEqual(sorted(tool_paths({"pattern": "KEY", "path": "/w", "glob": "**/.env*"})),
                         ["**/.env*", "/w"])

    def test_tool_paths_generic_keys(self):
        got = tool_paths({"target_file": "/a", "FilePath": "/b", "resource_uri": "/c",
                          "pattern": "/not", "command": "/not"})
        self.assertEqual(sorted(got), ["/a", "/b", "/c"])

    def test_tool_paths_strips_file_scheme(self):
        self.assertEqual(tool_paths({"uri": "file:///w/.env"}), ["/w/.env"])
        self.assertEqual(tool_paths({"uri": "FILE:///w/.env"}), ["/w/.env"])

    def test_tool_paths_percent_decoded_and_localhost(self):
        self.assertEqual(tool_paths({"uri": "file:///tmp/%2eenv"}), ["/tmp/%2eenv", "/tmp/.env"])
        self.assertIn("/w/.env", tool_paths({"uri": "file://localhost/w/%2Eenv"}))
        self.assertIn("/w/.env", tool_paths({"uri": "file://LOCALHOST/w/.env"}))

    def test_tool_globs_only_glob_key(self):
        self.assertEqual(tool_globs({"pattern": "KEY", "path": "/w", "glob": "*.py"}), ["*.py"])
        self.assertEqual(tool_globs({"glob": 5}), [])
        self.assertEqual(tool_globs("nope"), [])  # type: ignore[arg-type]

    def test_tool_paths_dedupes(self):
        self.assertEqual(tool_paths({"file_path": "/a", "target_file": "/a"}), ["/a"])

    def test_tool_paths_skips_non_string_and_non_dict(self):
        self.assertEqual(tool_paths({"file_path": 5, "path": None}), [])
        self.assertEqual(tool_paths("nope"), [])  # type: ignore[arg-type]

    def test_response_text_joins_stdout_stderr(self):
        self.assertEqual(response_text({"stdout": "out", "stderr": "err", "code": 0}),
                         "stdout\nout\nstderr\nerr\ncode")

    def test_response_text_handles_plain_string(self):
        self.assertEqual(response_text("hello"), "hello")

    def test_response_text_none_and_numbers(self):
        self.assertEqual(response_text(None), "")
        self.assertEqual(response_text(42), "")


if __name__ == "__main__":
    unittest.main()
