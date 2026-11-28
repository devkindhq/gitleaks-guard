from __future__ import annotations

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass

from .settings import Settings

SHIPPED_CONFIG = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "config", "gitleaks.toml")
)
# gitleaks loads ./.gitleaksignore from its working directory, so never run it in the project.
NEUTRAL_CWD = os.path.dirname(SHIPPED_CONFIG)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    line: int
    column: int


class ScanError(Exception):
    """kind is one of: missing, timeout, error, oversize. Never carries scanned text."""

    def __init__(self, kind: str, message: str = ""):
        super().__init__(message or kind)
        self.kind = kind


def _toml_literal(value: str) -> str:
    return "'''" + value + "'''" if "'''" not in value else json.dumps(value)


def _allowlist_config(base: str, regexes: tuple[str, ...]) -> str:
    lines = ["[extend]", "path = " + json.dumps(os.path.abspath(base)), "",
             "[[allowlists]]", 'description = "gitleaks-guard user allowlist"',
             'regexTarget = "match"', "regexes = ["]
    lines += ["  %s," % _toml_literal(r) for r in regexes]
    lines.append("]")
    return "\n".join(lines) + "\n"


def _run(data: bytes, settings: Settings, config: str) -> subprocess.CompletedProcess:
    gitleaks = settings.gitleaks_path
    if os.sep in gitleaks or (os.altsep and os.altsep in gitleaks):
        gitleaks = os.path.abspath(gitleaks)
    cmd = [
        gitleaks, "stdin", "--no-banner", "--redact", "--ignore-gitleaks-allow",
        "--report-format", "json", "--report-path", "-",
        "--config", config,
        "--max-decode-depth", str(settings.max_decode_depth),
    ]
    for rule in settings.enable_rules:
        cmd += ["--enable-rule", rule]
    try:
        return subprocess.run(
            cmd, input=data, capture_output=True,
            timeout=settings.scan_timeout_seconds,
            cwd=NEUTRAL_CWD,
        )
    except FileNotFoundError:
        raise ScanError("missing", "gitleaks binary not found") from None
    except subprocess.TimeoutExpired:
        raise ScanError("timeout", "gitleaks scan timed out") from None
    except OSError as exc:
        raise ScanError("error", "could not run gitleaks: %s" % type(exc).__name__) from None


def scan_text(text: str, settings: Settings) -> list[Finding]:
    if not text.strip():
        return []
    data = text.encode("utf-8", errors="replace")
    if len(data) > settings.max_input_megabytes * 1024 * 1024:
        raise ScanError("oversize", "input exceeds max_input_megabytes")

    base = os.path.abspath(settings.config_file) if settings.config_file else SHIPPED_CONFIG
    if settings.allow_regexes:
        with tempfile.TemporaryDirectory(prefix="gitleaks-guard-") as tmp:
            path = os.path.join(tmp, "gitleaks.toml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(_allowlist_config(base, settings.allow_regexes))
            proc = _run(data, settings, path)
    else:
        proc = _run(data, settings, base)

    if proc.returncode not in (0, 1):
        raise ScanError("error", "gitleaks exited with code %d" % proc.returncode)
    out = proc.stdout.decode("utf-8", "replace").strip()
    if proc.returncode == 0 and not out:
        return []
    try:
        report = json.loads(out)
        if not isinstance(report, list):
            raise ValueError
        findings = [Finding(str(r["RuleID"]), int(r["StartLine"]), int(r["StartColumn"]))
                    for r in report]
    except (ValueError, KeyError, TypeError):
        raise ScanError("error", "unparsable gitleaks report") from None
    if proc.returncode == 1 and not findings:
        raise ScanError("error", "gitleaks reported a leak but no findings parsed")
    return findings
