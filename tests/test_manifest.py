import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYS = [
    "prompt_mode", "pretool_mode", "posttool_mode",
    "prompt_failure", "pretool_failure", "posttool_failure",
    "gitleaks_path", "config_file", "enable_rules", "allow_regexes",
    "max_decode_depth", "scan_timeout_seconds", "max_input_megabytes",
    "oversize_failure", "protected_paths", "allowlist_paths",
]
TYPES = {"string", "number", "boolean", "directory", "file"}


def load(rel):
    return json.loads((ROOT / rel).read_text())


class ManifestTests(unittest.TestCase):
    def test_plugin_json_has_userconfig_keys(self):
        uc = load(".claude-plugin/plugin.json")["userConfig"]
        for key in KEYS:
            self.assertIn(key, uc)
            for field in ("type", "title", "description"):
                self.assertIn(field, uc[key], f"{key}.{field}")
            self.assertIn(uc[key]["type"], TYPES)

    def test_hooks_json_registers_three_events(self):
        hooks = load("hooks/hooks.json")["hooks"]
        self.assertEqual(set(hooks), {"UserPromptSubmit", "PreToolUse", "PostToolUse"})
        for groups in hooks.values():
            for group in groups:
                for h in group["hooks"]:
                    self.assertEqual(h["type"], "command")
                    self.assertTrue(
                        any("${CLAUDE_PLUGIN_ROOT}" in a for a in h["args"]))
                    self.assertGreater(h["timeout"], 10)
                    self.assertLess(h["timeout"], 30)

    def test_blocking_handlers_set_onfailure_block(self):
        hooks = load("hooks/hooks.json")["hooks"]
        handler = lambda ev: hooks[ev][0]["hooks"][0]
        self.assertEqual(handler("UserPromptSubmit")["onFailure"], "block")
        self.assertEqual(handler("PreToolUse")["onFailure"], "block")
        self.assertNotIn("onFailure", handler("PostToolUse"))

    def test_marketplace_lists_plugin_with_same_name(self):
        plugin = load(".claude-plugin/plugin.json")
        market = load(".claude-plugin/marketplace.json")
        entries = [p for p in market["plugins"] if p["name"] == plugin["name"]]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["source"], "./")


if __name__ == "__main__":
    unittest.main()
