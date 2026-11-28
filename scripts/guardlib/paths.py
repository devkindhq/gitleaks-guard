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


def _resolved(full: str, cwd: Optional[str]) -> Optional[str]:
    """Absolute, symlink-resolved form of full, or None when it cannot be resolved."""
    try:
        if not os.path.isabs(full):
            if not cwd:
                return None
            full = os.path.join(cwd, full)
        return os.path.realpath(os.path.normpath(full))
    except (ValueError, OSError):
        return None


def _match_one(full: str, settings: Settings) -> Optional[str]:
    base = os.path.basename(full)
    for glob in settings.allowlist_paths:
        if _matches(full, base, glob):
            return None
    for glob in settings.protected_paths:
        if _matches(full, base, glob):
            return glob
    return None


def match_protected(path: str, settings: Settings, cwd: Optional[str] = None) -> Optional[str]:
    """Return the protected glob matching path, or None. Allowlist wins per candidate.

    Candidates are the raw path and its resolved form (joined with cwd when relative,
    normalised, symlinks followed), so a symlink to a protected file is caught.
    A relative path with no cwd is matched raw only.
    """
    if not path:
        return None
    full = _expand(path)
    candidates = [full]
    resolved = _resolved(full, cwd)
    if resolved is not None and resolved != full:
        candidates.append(resolved)
    for candidate in candidates:
        glob = _match_one(candidate, settings)
        if glob is not None:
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


def bash_command_hits(command: str, settings: Settings, cwd: Optional[str] = None) -> list[str]:
    """Best effort: distinct tokens of a Bash command that match a protected path."""
    hits: list[str] = []
    for token in _tokens(command):
        # Bare words (ls, git, -la) are not paths; resolving them against a cwd inside a
        # protected tree would match every token. Only path-shaped tokens get the cwd join.
        path_like = "/" in token or token[0] in ".~"
        if token not in hits and match_protected(token, settings, cwd if path_like else None) is not None:
            hits.append(token)
    return hits
