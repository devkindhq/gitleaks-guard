import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_SCHEMA = "https://agent-plugins.org/schemas/1.1.0/plugin.schema.json"
HOOKS_SCHEMA = "https://agent-plugins.org/schemas/1.1.0/hooks.schema.json"
EVENTS = {"UserPromptSubmit", "PreToolUse", "PostToolUse"}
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

    def test_root_plugin_json_has_required_spec_keys(self):
        plugin = load("plugin.json")
        self.assertEqual(plugin["$schema"], PLUGIN_SCHEMA)
        self.assertEqual(plugin["name"], "gitleaks-guard")
        claude = load(".claude-plugin/plugin.json")
        for key in ("name", "version", "description", "license", "homepage",
                    "repository", "keywords", "displayName"):
            self.assertEqual(plugin[key], claude[key], key)
        # Only keys the Agent Plugins spec allows at the top level.
        allowed = {"$schema", "name", "displayName", "version", "description",
                   "author", "homepage", "repository", "license",
                   "privacyPolicyUrl", "termsOfServiceUrl", "keywords",
                   "extensions"}
        self.assertTrue(set(plugin) <= allowed, set(plugin) - allowed)

    def test_schema_versions_match_across_spec_files(self):
        plugin = load("plugin.json")
        hooks = load("hooks.json")
        claude = load(".claude-plugin/plugin.json")
        self.assertEqual(plugin["$schema"], claude["$schema"])
        self.assertEqual(hooks["$schema"], HOOKS_SCHEMA)
        for schema in (plugin["$schema"], hooks["$schema"]):
            self.assertIn("/schemas/1.1.0/", schema)

    def test_root_hooks_json_is_spec_shaped(self):
        hooks = load("hooks.json")
        self.assertEqual(set(hooks), {"$schema", "hooks"})
        self.assertEqual(set(hooks["hooks"]), EVENTS)
        for event, handlers in hooks["hooks"].items():
            self.assertEqual(len(handlers), 1, event)
            for h in handlers:
                # The portable handler is a closed object: command, args, extensions.
                self.assertTrue({"command", "args"} <= set(h) <= {"command", "args", "extensions"}, event)
                self.assertEqual(h["command"], "python3")
                self.assertNotIn(" ", h["command"])
                self.assertEqual(h["args"], ["${PLUGIN_ROOT}/scripts/guard.py"])
                self.assertNotIn("CLAUDE_PLUGIN_ROOT", json.dumps(h))
                for claude_only in ("type", "timeout", "onFailure", "matcher"):
                    self.assertNotIn(claude_only, h, event)

    def test_root_hooks_match_claude_hooks(self):
        claude = load("hooks/hooks.json")["hooks"]
        spec = load("hooks.json")["hooks"]
        self.assertEqual(set(claude), set(spec))
        for event in spec:
            self.assertEqual(spec[event][0]["command"], claude[event][0]["hooks"][0]["command"])
            self.assertEqual(spec[event][0]["args"][0].replace("${PLUGIN_ROOT}", "${CLAUDE_PLUGIN_ROOT}"),
                             claude[event][0]["hooks"][0]["args"][0])


if __name__ == "__main__":
    unittest.main()
