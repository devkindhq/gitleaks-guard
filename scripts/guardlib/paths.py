from __future__ import annotations

import fnmatch
import os
import re
import shlex
from typing import Optional

from .settings import Settings

_OPERATORS = re.compile(r"[;|&<>()]+")
_QUOTES = "'\""


def _expand(value: str) -> str:
    return os.path.expanduser(value)


def _matches(path: str, base: str, glob: str) -> bool:
    pattern = _expand(glob)
    pattern = pattern.casefold()
    return (fnmatch.fnmatchcase(path.casefold(), pattern)
            or fnmatch.fnmatchcase(base.casefold(), pattern))


def match_protected(path: str, settings: Settings) -> Optional[str]:
    """Return the protected glob matching path, or None. Allowlist wins. String match only."""
    if not path:
        return None
    full = _expand(path)
    base = os.path.basename(full)
    for glob in settings.allowlist_paths:
        if _matches(full, base, glob):
            return None
    for glob in settings.protected_paths:
        if _matches(full, base, glob):
            return glob
    return None


def _tokens(command: str) -> list[str]:
    try:
        raw = shlex.split(command)
    except ValueError:
        raw = command.split()
    out: list[str] = []
    for token in raw:
        for part in _OPERATORS.split(token):
            part = part.strip(_QUOTES)
            if part:
                out.append(part)
    return out


def bash_command_hits(command: str, settings: Settings) -> list[str]:
    """Best effort: distinct tokens of a Bash command that match a protected path."""
    hits: list[str] = []
    for token in _tokens(command):
        if token not in hits and match_protected(token, settings) is not None:
            hits.append(token)
    return hits
