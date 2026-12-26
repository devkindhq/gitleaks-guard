from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Callable, Mapping

PREFIX = "CLAUDE_PLUGIN_OPTION_"
# Agent Plugins clients pass plugin settings with this prefix instead. It is
# checked first; the CLAUDE_PLUGIN_OPTION_ prefix is the fallback.
SPEC_PREFIX = "PLUGIN_OPTION_"

PRE_MODES = ("block", "warn", "off")
POST_MODES = ("redact", "warn", "off")
FAILURES = ("closed", "open")

DEFAULT_PROTECTED = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx",
    "~/.ssh/*", "~/.aws/credentials", "*.token", "auth.json",
)
DEFAULT_ALLOWLIST = (".env.example", ".env.sample", ".env.template")


@dataclass(frozen=True)
class Settings:
    prompt_mode: str = "block"
    pretool_mode: str = "block"
    posttool_mode: str = "redact"
    prompt_failure: str = "closed"
    pretool_failure: str = "closed"
    posttool_failure: str = "open"
    gitleaks_path: str = "gitleaks"
    config_file: str = ""
    enable_rules: tuple[str, ...] = ()
    allow_regexes: tuple[str, ...] = ()
    max_decode_depth: int = 5
    scan_timeout_seconds: float = 10
    max_input_megabytes: float = 5
    oversize_failure: str = "closed"
    protected_paths: tuple[str, ...] = DEFAULT_PROTECTED
    allowlist_paths: tuple[str, ...] = DEFAULT_ALLOWLIST
    warnings: tuple[str, ...] = ()


def parse_list(raw: str) -> tuple[str, ...]:
    """JSON array, else newline separated, else comma separated."""
    text = raw.strip()
    if text.startswith("["):
        try:
            data = json.loads(text)
            # Only a JSON list of strings counts as JSON. Anything else, such as
            # the regex "[1,2]" (valid JSON of ints), is a comma joined value.
            if isinstance(data, list) and all(isinstance(x, str) for x in data):
                return tuple(str(x).strip() for x in data if str(x).strip())
        except ValueError:
            pass
    if "\n" in text:
        return tuple(p.strip() for p in text.split("\n") if p.strip())
    return tuple(p.strip() for p in _split_commas(text) if p.strip())


def _split_commas(text: str) -> list[str]:
    # Claude Code joins list options with "," (observed on 2.1.332), so a comma
    # inside {} [] () (for example the regex a{1,3}) must not split an item.
    # Backslash-escaped characters are ignored; if brackets end unbalanced the
    # value is malformed, so fall back to splitting on every comma.
    parts, depth, start, i = [], 0, 0, 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return parts if depth == 0 else text.split(",")


def load_settings(env: Mapping[str, str]) -> Settings:
    warnings: list[str] = []

    def raw(key: str) -> str:
        name = key.upper()
        # The spec prefix wins when it is set to a non-empty value. An empty
        # value there is treated as unset and falls through to the fallback.
        for prefix in (SPEC_PREFIX, PREFIX):
            v = (env.get(prefix + name) or "").strip()
            if v:
                return v
        return ""

    def choice(key: str, allowed: tuple[str, ...], default: str) -> str:
        v = raw(key)
        if not v:
            return default
        if v.lower() in allowed:
            return v.lower()
        warnings.append(
            "invalid %s %r, using %r (allowed: %s)" % (key, v, default, "|".join(allowed))
        )
        return default

    def number(key: str, cast: Callable, default, minimum_exclusive: bool):
        v = raw(key)
        if not v:
            return default
        try:
            n = cast(v)
            if isinstance(n, float) and not math.isfinite(n):
                raise ValueError
            if n < 0 or (minimum_exclusive and n == 0):
                raise ValueError
            return n
        except ValueError:
            warnings.append("invalid %s %r, using %r" % (key, v, default))
            return default

    def text(key: str, default: str) -> str:
        return raw(key) or default

    def items(key: str, default: tuple[str, ...]) -> tuple[str, ...]:
        v = raw(key)
        return parse_list(v) if v else default

    fields = dict(
        prompt_mode=choice("prompt_mode", PRE_MODES, "block"),
        pretool_mode=choice("pretool_mode", PRE_MODES, "block"),
        posttool_mode=choice("posttool_mode", POST_MODES, "redact"),
        prompt_failure=choice("prompt_failure", FAILURES, "closed"),
        pretool_failure=choice("pretool_failure", FAILURES, "closed"),
        posttool_failure=choice("posttool_failure", FAILURES, "open"),
        gitleaks_path=text("gitleaks_path", "gitleaks"),
        config_file=text("config_file", ""),
        enable_rules=items("enable_rules", ()),
        allow_regexes=items("allow_regexes", ()),
        max_decode_depth=number("max_decode_depth", int, 5, False),
        scan_timeout_seconds=number("scan_timeout_seconds", float, 10, True),
        max_input_megabytes=number("max_input_megabytes", float, 5, True),
        oversize_failure=choice("oversize_failure", FAILURES, "closed"),
        protected_paths=items("protected_paths", DEFAULT_PROTECTED),
        allowlist_paths=items("allowlist_paths", DEFAULT_ALLOWLIST),
    )
    return Settings(warnings=tuple(warnings), **fields)
