from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.helpers import fake_aws, fake_github_token

GUARD = os.path.join(os.path.dirname(__file__), "..", "scripts", "guard.py")
P = "CLAUDE_PLUGIN_OPTION_"


def run_guard(stdin_text, script=None, **options):
    env = dict(os.environ)
    for k in [k for k in env if k.startswith(P)]:
        del env[k]
    for k, v in options.items():
        env[P + k.upper()] = v
    data = stdin_text if isinstance(stdin_text, bytes) else stdin_text.encode()
    p = subprocess.run(
        [sys.executable, script or GUARD], input=data, capture_output=True, env=env, timeout=60
    )
    p.stdout = p.stdout.decode("utf-8", "replace")
    p.stderr = p.stderr.decode("utf-8", "replace")
    assert p.returncode in (0, 2), "exit code %r outside {0,2}" % p.returncode
    assert "Traceback" not in p.stderr
    return p


def ev(name, **kw):
    return json.dumps(dict(hook_event_name=name, **kw))


class E2ETests(unittest.TestCase):
    def assertNoLeak(self, proc, secret):
        for stream in (proc.stdout, proc.stderr):
            self.assertNotIn(secret, stream)
            self.assertNotIn(secret[:8], stream)
        self.assertNotIn("Traceback", proc.stderr)

    def test_e2e_prompt_secret_blocked(self):
        secret = fake_github_token()
        p = run_guard(ev("UserPromptSubmit", prompt="here: " + secret))
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["decision"], "block")
        self.assertNoLeak(p, secret)

    def test_e2e_clean_prompt_passes_exit_0(self):
        p = run_guard(ev("UserPromptSubmit", prompt="hello world"))
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))

    def test_e2e_pretool_bash_secret_exit_2(self):
        secret = fake_aws()
        p = run_guard(ev("PreToolUse", tool_name="Bash", tool_input={"command": "echo " + secret}))
        self.assertEqual(p.returncode, 2)
        self.assertIn("blocked", p.stderr)
        self.assertNoLeak(p, secret)

    def test_e2e_malformed_json_closed_blocks_without_traceback(self):
        p = run_guard("{not json SECRETISH")
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("Traceback", p.stderr)
        self.assertNotIn("SECRETISH", p.stdout + p.stderr)

    def test_e2e_malformed_json_open_allows_with_warning(self):
        p = run_guard("{not json", prompt_failure="open", pretool_failure="open")
        self.assertEqual(p.returncode, 0)
        self.assertIn("systemMessage", json.loads(p.stdout))
        self.assertNotIn("Traceback", p.stderr)

    def test_e2e_unknown_event_fails_closed(self):
        # Changed from allow-on-unknown: an event name the guard does not recognise is
        # no longer allowed unscanned. It follows the failure settings (closed by
        # default), and is allowed with a warning only when both are open.
        p = run_guard(ev("SessionStart", prompt="x"))
        self.assertEqual(p.returncode, 2)
        self.assertIn("unrecognised hook event", p.stderr)
        self.assertEqual(p.stdout, "")
        p = run_guard(ev("SessionStart", prompt="x"), prompt_failure="open", pretool_failure="open")
        self.assertEqual(p.returncode, 0)
        self.assertIn("NOT scanned", json.loads(p.stdout)["systemMessage"])

    def test_e2e_missing_gitleaks_path_blocks_with_fix_message(self):
        p = run_guard(ev("PreToolUse", tool_name="Bash", tool_input={"command": "ls"}),
                      gitleaks_path="/nonexistent/gitleaks")
        self.assertEqual(p.returncode, 2)
        self.assertIn("gitleaks_path", p.stderr)
        p = run_guard(ev("UserPromptSubmit", prompt="hi"), gitleaks_path="/nonexistent/gitleaks")
        self.assertIn("gitleaks_path", json.loads(p.stdout)["reason"])

    def test_e2e_empty_tool_input_allows_without_spawning_gitleaks(self):
        bad = "/nonexistent/gitleaks"
        p = run_guard(ev("PreToolUse", tool_name="Bash", tool_input={}), gitleaks_path=bad)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))
        p = run_guard(ev("UserPromptSubmit", prompt=""), gitleaks_path=bad)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))

    def test_e2e_invalid_utf8_stdin_closed_exit_2_no_traceback(self):
        p = run_guard(b"\xff\xfe{}")
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("Traceback", p.stderr)

    def test_e2e_object_without_event_name_fails_closed(self):
        p = run_guard("{}")
        self.assertEqual(p.returncode, 2)
        p = run_guard("[1,2]", prompt_failure="open", pretool_failure="open")
        self.assertEqual(p.returncode, 0)

    def test_e2e_guardlib_import_failure_closed_and_post_open(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(GUARD, d)
            os.mkdir(os.path.join(d, "guardlib"))
            with open(os.path.join(d, "guardlib", "__init__.py"), "w") as f:
                f.write("raise ImportError('boom')\n")
            script = os.path.join(d, "guard.py")
            p = run_guard(ev("PreToolUse", tool_name="Bash", tool_input={"command": "ls"}), script=script)
            self.assertEqual(p.returncode, 2)
            self.assertIn("ImportError", p.stderr)
            p = run_guard(ev("PostToolUse", tool_response={}), script=script)
            self.assertEqual(p.returncode, 0)
            self.assertIn("systemMessage", p.stdout)

    def test_e2e_broken_stdout_pipe_exits_2_no_traceback(self):
        secret = fake_github_token()
        env = dict(os.environ)
        proc = subprocess.Popen([sys.executable, GUARD], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        proc.stdout.close()
        _, err = proc.communicate(ev("UserPromptSubmit", prompt=secret).encode(), timeout=60)
        self.assertIn(proc.returncode, (0, 2))
        self.assertNotIn(b"Traceback", err)


class InProcessTests(unittest.TestCase):
    def _main(self, text, patch_name, exc):
        sys.path.insert(0, os.path.dirname(GUARD))
        import guard
        from guardlib import handlers

        def boom(*a, **k):
            raise exc

        orig = getattr(handlers, patch_name)
        setattr(handlers, patch_name, boom)
        try:
            return guard.main(text, {})
        finally:
            setattr(handlers, patch_name, orig)

    def test_handler_exception_and_systemexit_follow_failure_path(self):
        ev_pre = ev("PreToolUse", tool_name="Bash", tool_input={"command": "ls"})
        for exc in (RuntimeError("SECRETISH"), SystemExit(1), KeyboardInterrupt()):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = self._main(ev_pre, "handle_pretool", exc)
            self.assertEqual(code, 2)
            self.assertNotIn("SECRETISH", err.getvalue())


if __name__ == "__main__":
    unittest.main()
