from __future__ import annotations

from typing import Iterator
from urllib.parse import unquote

PATH_KEYS = ("file_path", "path", "notebook_path", "glob")
_PATH_KEY_PARTS = ("path", "file", "uri")
_FILE_SCHEME = "file://"
_LOCALHOST = "localhost"


def iter_strings(value: object) -> Iterator[str]:
    """Yield every str in nested containers, dict keys included (key before its value).

    Iterative, so arbitrarily deep nesting cannot raise RecursionError.
    """
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            for k, v in reversed(list(item.items())):
                stack.append(v)
                stack.append(k)
        elif isinstance(item, (list, tuple)):
            stack.extend(reversed(item))
        elif isinstance(item, (set, frozenset)):
            stack.extend(item)


def tool_paths(tool_input: dict) -> list[str]:
    if not isinstance(tool_input, dict):
        return []
    out: list[str] = []
    for key, value in tool_input.items():
        if not isinstance(value, str) or not isinstance(key, str):
            continue
        lowered = key.lower()
        if key in PATH_KEYS or any(part in lowered for part in _PATH_KEY_PARTS):
            candidates = [value]
            if value[:len(_FILE_SCHEME)].lower() == _FILE_SCHEME:
                value = value[len(_FILE_SCHEME):]
                if value[:len(_LOCALHOST)].lower() == _LOCALHOST and value[len(_LOCALHOST):len(_LOCALHOST) + 1] == "/":
                    value = value[len(_LOCALHOST):]
                candidates = [value, unquote(value)]
            for candidate in candidates:
                if candidate not in out:
                    out.append(candidate)
    return out


def tool_globs(tool_input: dict) -> list[str]:
    """Values of the glob key (Grep and similar), which are patterns, not literal paths."""
    if not isinstance(tool_input, dict):
        return []
    value = tool_input.get("glob")
    return [value] if isinstance(value, str) and value else []


def response_text(tool_response: object) -> str:
    return "\n".join(iter_strings(tool_response))
