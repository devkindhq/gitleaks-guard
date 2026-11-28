from __future__ import annotations

from typing import Iterator

PATH_KEYS = ("file_path", "path", "notebook_path", "glob")
_PATH_KEY_PARTS = ("path", "file", "uri")
_FILE_SCHEME = "file://"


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
            if value[:len(_FILE_SCHEME)].lower() == _FILE_SCHEME:
                value = value[len(_FILE_SCHEME):]
            if value not in out:
                out.append(value)
    return out


def response_text(tool_response: object) -> str:
    return "\n".join(iter_strings(tool_response))
