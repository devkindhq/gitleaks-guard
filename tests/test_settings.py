from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from guardlib.settings import Settings, load_settings  # noqa: E402

MANIFEST = os.path.join(os.path.dirname(__file__), "..", ".claude-plugin", "plugin.json")


def env(**kw):
    return {"CLAUDE_PLUGIN_OPTION_" + k.upper(): v for k, v in kw.items()}


class SettingsTests(unittest.TestCase):
    def test_defaults_when_env_empty(self):
        s = load_settings({})
        self.assertEqual(s.prompt_mode, "block")
        self.assertEqual(s.pretool_mode, "block")
        self.assertEqual(s.posttool_mode, "redact")
        self.assertEqual(s.prompt_failure, "closed")
        self.assertEqual(s.pretool_failure, "closed")
        self.assertEqual(s.posttool_failure, "open")
        self.assertEqual(s.gitleaks_path, "gitleaks")
        self.assertEqual(s.config_file, "")
        self.assertEqual(s.enable_rules, ())
        self.assertEqual(s.allow_regexes, ())
        self.assertEqual(s.max_decode_depth, 5)
        self.assertEqual(s.scan_timeout_seconds, 10)
        self.assertEqual(s.max_input_megabytes, 5)
        self.assertEqual(s.oversize_failure, "closed")
        self.assertEqual(s.warnings, ())
        self.assertEqual(
            s.protected_paths,
            (".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx",
             "~/.ssh/*", "~/.aws/credentials", "*.token", "auth.json"),
        )
        self.assertEqual(
            s.allowlist_paths, (".env.example", ".env.sample", ".env.template")
        )

    def test_defaults_match_manifest(self):
        with open(MANIFEST) as f:
            cfg = json.load(f)["userConfig"]
        s = load_settings({})
        for key, spec in cfg.items():
            if "default" in spec:
                got = getattr(s, key)
                want = spec["default"]
                if isinstance(want, list):
                    want = tuple(want)
                self.assertEqual(got, want, key)

    def test_one_field_per_manifest_key(self):
        with open(MANIFEST) as f:
            cfg = json.load(f)["userConfig"]
        fields = set(Settings.__dataclass_fields__) - {"warnings"}
        self.assertEqual(fields, set(cfg))

    def test_empty_value_means_default(self):
        s = load_settings(env(prompt_mode="", max_decode_depth="  ", protected_paths=""))
        self.assertEqual(s.prompt_mode, "block")
        self.assertEqual(s.max_decode_depth, 5)
        self.assertEqual(s.protected_paths[0], ".env")
        self.assertEqual(s.warnings, ())

    def test_reads_plugin_option_env(self):
        s = load_settings(env(prompt_mode="warn", gitleaks_path="/opt/gl", posttool_failure="closed"))
        self.assertEqual(s.prompt_mode, "warn")
        self.assertEqual(s.gitleaks_path, "/opt/gl")
        self.assertEqual(s.posttool_failure, "closed")
        self.assertEqual(s.warnings, ())

    def test_mode_is_case_insensitive(self):
        self.assertEqual(load_settings(env(prompt_mode="OFF")).prompt_mode, "off")

    def test_list_accepts_json_array_and_newline_separated(self):
        s = load_settings(env(enable_rules='["a-rule", "b-rule"]'))
        self.assertEqual(s.enable_rules, ("a-rule", "b-rule"))
        s = load_settings(env(enable_rules="a-rule\nb-rule\n\n"))
        self.assertEqual(s.enable_rules, ("a-rule", "b-rule"))
        s = load_settings(env(enable_rules="a-rule, b-rule"))
        self.assertEqual(s.enable_rules, ("a-rule", "b-rule"))

    def test_list_regex_with_comma_inside_newline_form_is_kept(self):
        s = load_settings(env(allow_regexes="a{1,3}\nfoo"))
        self.assertEqual(s.allow_regexes, ("a{1,3}", "foo"))

    def test_list_comma_joined_as_claude_code_exports_it(self):
        # Observed live on Claude Code 2.1.332: multiple:true values arrive comma joined.
        s = load_settings({"CLAUDE_PLUGIN_OPTION_PROTECTED_PATHS": "*.secretx,tmp/*"})
        self.assertEqual(s.protected_paths, ("*.secretx", "tmp/*"))

    def test_comma_inside_regex_quantifier_or_class_is_kept(self):
        s = load_settings({"CLAUDE_PLUGIN_OPTION_ALLOW_REGEXES": "a{1,3}x,b,[x,y]z"})
        self.assertEqual(s.allow_regexes, ("a{1,3}x", "b", "[x,y]z"))

    def test_malformed_brackets_do_not_swallow_later_items(self):
        ar = lambda v: load_settings({"CLAUDE_PLUGIN_OPTION_ALLOW_REGEXES": v}).allow_regexes
        self.assertEqual(ar("[abc,def"), ("[abc", "def"))
        self.assertEqual(ar("a(,b,c"), ("a(", "b", "c"))
        self.assertEqual(ar("a\\(,b"), ("a\\(", "b"))

    def test_nested_and_empty_comma_items(self):
        ar = lambda v: load_settings({"CLAUDE_PLUGIN_OPTION_ALLOW_REGEXES": v}).allow_regexes
        self.assertEqual(ar("a{1,{2,3}},b"), ("a{1,{2,3}}", "b"))
        self.assertEqual(ar("a,,b,"), ("a", "b"))

    def test_valid_json_that_is_not_a_string_list_stays_one_regex(self):
        ar = lambda v: load_settings({"CLAUDE_PLUGIN_OPTION_ALLOW_REGEXES": v}).allow_regexes
        self.assertEqual(ar("[1,2]"), ("[1,2]",))
        self.assertEqual(ar('["a,b","c"]'), ("a,b", "c"))

    def test_invalid_mode_falls_back_to_default_and_records_warning(self):
        s = load_settings(env(prompt_mode="explode", posttool_mode="nope", oversize_failure="maybe"))
        self.assertEqual(s.prompt_mode, "block")
        self.assertEqual(s.posttool_mode, "redact")
        self.assertEqual(s.oversize_failure, "closed")
        self.assertEqual(len(s.warnings), 3)
        self.assertIn("prompt_mode", s.warnings[0])

    def test_redact_not_valid_for_prompt_mode(self):
        s = load_settings(env(prompt_mode="redact"))
        self.assertEqual(s.prompt_mode, "block")
        self.assertEqual(len(s.warnings), 1)

    def test_posttool_block_is_invalid_and_falls_back(self):
        s = load_settings(env(posttool_mode="block"))
        self.assertEqual(s.posttool_mode, "redact")
        self.assertEqual(len(s.warnings), 1)
        self.assertIn("posttool_mode", s.warnings[0])
        self.assertEqual(load_settings(env(posttool_mode="off")).posttool_mode, "off")

    def test_numbers_parse(self):
        s = load_settings(env(max_decode_depth="3", scan_timeout_seconds="2.5", max_input_megabytes="12"))
        self.assertEqual(s.max_decode_depth, 3)
        self.assertEqual(s.scan_timeout_seconds, 2.5)
        self.assertEqual(s.max_input_megabytes, 12)

    def test_unparsable_or_out_of_range_numbers_fall_back(self):
        s = load_settings(env(max_decode_depth="abc", scan_timeout_seconds="-1", max_input_megabytes="nan"))
        self.assertEqual(s.max_decode_depth, 5)
        self.assertEqual(s.scan_timeout_seconds, 10)
        self.assertEqual(s.max_input_megabytes, 5)
        self.assertEqual(len(s.warnings), 3)

    def test_frozen(self):
        with self.assertRaises(Exception):
            load_settings({}).prompt_mode = "off"

    def test_reads_spec_plugin_option_prefix(self):
        s = load_settings({"PLUGIN_OPTION_PROMPT_MODE": "warn",
                           "PLUGIN_OPTION_GITLEAKS_PATH": "/opt/gl",
                           "PLUGIN_OPTION_ENABLE_RULES": "a-rule\nb-rule"})
        self.assertEqual(s.prompt_mode, "warn")
        self.assertEqual(s.gitleaks_path, "/opt/gl")
        self.assertEqual(s.enable_rules, ("a-rule", "b-rule"))
        self.assertEqual(s.warnings, ())

    def test_spec_prefix_wins_over_claude_prefix(self):
        s = load_settings({"PLUGIN_OPTION_PROMPT_MODE": "warn",
                           "CLAUDE_PLUGIN_OPTION_PROMPT_MODE": "off",
                           "CLAUDE_PLUGIN_OPTION_POSTTOOL_MODE": "off"})
        self.assertEqual(s.prompt_mode, "warn")
        # Keys only set under the fallback prefix still come through.
        self.assertEqual(s.posttool_mode, "off")

    def test_empty_spec_value_falls_back_to_claude_prefix(self):
        s = load_settings({"PLUGIN_OPTION_PROMPT_MODE": "  ",
                           "CLAUDE_PLUGIN_OPTION_PROMPT_MODE": "warn"})
        self.assertEqual(s.prompt_mode, "warn")
        self.assertEqual(s.warnings, ())

    def test_invalid_spec_value_falls_back_to_default_with_warning(self):
        s = load_settings({"PLUGIN_OPTION_PROMPT_MODE": "explode",
                           "CLAUDE_PLUGIN_OPTION_PROMPT_MODE": "warn"})
        self.assertEqual(s.prompt_mode, "block")
        self.assertEqual(len(s.warnings), 1)


if __name__ == "__main__":
    unittest.main()
