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
        if token in hits:
            continue
        # Raw token first. Then every token is resolved against cwd, but a resolved hit only
        # counts when the path exists, so bare words (ls, -la) in a protected cwd stay clear.
        if match_protected(token, settings) is not None or _existing_hit(token, settings, cwd):
            hits.append(token)
    return hits


def _existing_hit(token: str, settings: Settings, cwd: Optional[str]) -> bool:
    full = _expand(token)
    resolved = _resolved(full, cwd)
    if resolved is None:
        return False
    try:
        if not os.path.lexists(os.path.join(cwd, full) if cwd and not os.path.isabs(full) else full):
            return False
    except (ValueError, OSError):
        return False
    return _match_one(resolved, settings) is not None


_BRACES = re.compile(r"\{([^{}]*)\}")


def _expand_braces(glob: str) -> list[str]:
    out = [glob]
    for _ in range(8):  # bounded, simple (non-nested) groups only
        nxt: list[str] = []
        changed = False
        for item in out:
            m = _BRACES.search(item)
            if not m:
                nxt.append(item)
                continue
            changed = True
            for alt in m.group(1).split(","):
                nxt.append(item[:m.start()] + alt + item[m.end():])
        out = nxt[:64]
        if not changed:
            break
    return out


def glob_could_match_protected(glob: str, settings: Settings) -> bool:
    """Best effort: could this user glob match a protected name? Wildcard-only globs are ignored."""
    for variant in _expand_braces(glob):
        user = _expand(variant).casefold()
        base = user.rsplit("/", 1)[-1]
        if not user.strip("*/"):
            continue
        for protected in settings.protected_paths:
            pat = _expand(protected).casefold()
            if "/" in pat:
                if fnmatch.fnmatchcase(pat, user) or fnmatch.fnmatchcase(user, pat):
                    return True
                continue
            if fnmatch.fnmatchcase(pat, base) or fnmatch.fnmatchcase(base, pat):
                return True
    return False
