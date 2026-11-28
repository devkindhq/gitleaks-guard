from __future__ import annotations

from typing import Iterator

PATH_KEYS = ("file_path", "path", "notebook_path")


def iter_strings(value: object) -> Iterator[str]:
    """Yield every str value in nested containers (dict keys excluded).

    Iterative, so arbitrarily deep nesting cannot raise RecursionError.
    """
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, (list, tuple)):
            stack.extend(reversed(item))
        elif isinstance(item, (set, frozenset)):
            stack.extend(item)


def tool_paths(tool_input: dict) -> list[str]:
    if not isinstance(tool_input, dict):
        return []
    return [tool_input[k] for k in PATH_KEYS if isinstance(tool_input.get(k), str)]


def response_text(tool_response: object) -> str:
    return "\n".join(iter_strings(tool_response))
