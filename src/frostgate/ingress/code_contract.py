"""Opt-in reduction of fenced code to public Python interface contracts.

This helper is disabled by default. When enabled, fenced Python blocks are
replaced by public declarations only: function bodies, defaults, comments,
docstrings, imports, decorators, and private declarations are removed. Other
languages, malformed/oversized blocks, and unterminated fences are replaced by
an omission marker instead of being forwarded unchanged.

Only fenced Markdown code is considered, including fences nested in blockquotes
and list items. Tabs in fence, container, and body lines are expanded to
four-column tab stops before matching and parsing. Fence-like lines that are not
valid CommonMark fences fail closed through the matching closing fence or end of
input. Prose, inline code, and unfenced
source are not detected. Fence info strings are normalized to the recognized
language label. The output is a non-runnable summary, not an equivalence
transformation, and annotations or public signatures may still reveal domain
details. Parsing is synchronous and bounded per block.
"""

from __future__ import annotations

import ast
import copy
from typing import Final

__all__ = [
    "NO_PUBLIC_CONTRACT",
    "OMITTED_CODE_BLOCK",
    "contract_only_code_blocks",
]

OMITTED_CODE_BLOCK: Final[str] = "[frostgate: code block omitted]"
NO_PUBLIC_CONTRACT: Final[str] = "[frostgate: no public declarations]"
_MAX_BLOCK_BYTES = 1_048_576
_LANGUAGE_ALIASES = {
    "py": "python",
    "python": "python",
    "python3": "python",
    "pyi": "python",
}
_Container = tuple[str, int]


def contract_only_code_blocks(text: str, enabled: bool = False) -> tuple[str, int]:
    """Reduce fenced code blocks to public Python contracts when enabled.

    Returns the transformed Markdown and the number of code blocks rewritten.
    Disabled calls return ``(text, 0)``. Unsupported or unparseable blocks are
    replaced with :data:`OMITTED_CODE_BLOCK` rather than forwarded.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not enabled:
        return text, 0

    lines = text.splitlines(keepends=True)
    output: list[str] = []
    total = 0
    index = 0
    containers: list[_Container] = []
    while index < len(lines):
        line = lines[index]
        content = _without_line_ending(line).expandtabs(4)
        if not content.strip(" \t"):
            output.append(line)
            index += 1
            continue

        containers, pos = _parse_line_containers(content, containers)
        opening = _fence_open(content[pos:])
        if opening is None:
            suspicious = _loose_fence_open(content)
            if suspicious is not None:
                prefix, marker, width, _trailing = suspicious
                output.append(prefix + OMITTED_CODE_BLOCK + "\n")
                close_index = index + 1
                while close_index < len(lines):
                    close = _without_line_ending(lines[close_index]).expandtabs(4)
                    candidate = _loose_fence_open(close)
                    if (
                        candidate is not None
                        and candidate[1] == marker
                        and candidate[2] >= width
                        and candidate[3] == ""
                    ):
                        break
                    close_index += 1
                total += 1
                if close_index == len(lines):
                    break
                index = close_index + 1
                continue
            output.append(line)
            index += 1
            continue

        marker, width, language, fence_indent = opening
        close_index = index + 1
        while close_index < len(lines):
            close_content = _without_line_ending(lines[close_index]).expandtabs(4)
            matched, close_pos = _match_containers(close_content, containers)
            if matched and _is_closing_fence(close_content[close_pos:], marker, width):
                break
            close_index += 1

        opening_prefix = content[:pos] + " " * fence_indent
        block_prefix = _container_prefix(containers) + " " * fence_indent
        opening_ending = _line_ending(line) or "\n"
        output.append(_fence_line(opening_prefix, marker, width, language, opening_ending))
        if close_index == len(lines):
            # Fail closed: everything after an unterminated fence is its body.
            output.append(block_prefix + OMITTED_CODE_BLOCK + "\n")
            total += 1
            break

        body_parts: list[str] = []
        for body_line in lines[index + 1 : close_index]:
            body_content = _without_line_ending(body_line).expandtabs(4)
            body_ending = _line_ending(body_line)
            matched, body_pos = _match_containers(body_content, containers)
            if not matched:
                body_parts.append(body_content + body_ending)
                continue
            body_rest = _strip_up_to_spaces(body_content[body_pos:], fence_indent)
            body_parts.append(body_rest + body_ending)
        transformed, changed = _contract_body("".join(body_parts), language)
        output.append(_prefix_block(transformed, block_prefix))
        total += changed
        output.append(block_prefix + marker * width + _line_ending(lines[close_index]))
        index = close_index + 1

    return "".join(output), total


def _contract_body(source: str, language: str | None) -> tuple[str, int]:
    if language not in _LANGUAGE_ALIASES:
        return OMITTED_CODE_BLOCK + "\n", 1
    try:
        size = len(source.encode("utf-8"))
    except UnicodeError:
        return OMITTED_CODE_BLOCK + "\n", 1
    if size > _MAX_BLOCK_BYTES:
        return OMITTED_CODE_BLOCK + "\n", 1
    contract = _python_contract(source)
    if contract is None:
        return OMITTED_CODE_BLOCK + "\n", 1
    if not contract:
        return NO_PUBLIC_CONTRACT + "\n", 1
    return contract + "\n", 1


def _python_contract(source: str) -> str | None:
    try:
        tree = ast.parse(source)
        body = [
            contracted
            for node in tree.body
            if (contracted := _contract_top_level(node)) is not None
        ]
        if not body:
            return ""
        return ast.unparse(ast.Module(body=body, type_ignores=[]))
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError, AttributeError):
        return None


def _public(name: str) -> bool:
    if not name.startswith("_"):
        return True
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _contract_top_level(node: ast.stmt) -> ast.stmt | None:
    if isinstance(node, ast.AnnAssign):
        if isinstance(node.target, ast.Name) and _public(node.target.id):
            cloned = copy.deepcopy(node)
            cloned.value = None
            return cloned
        return None
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if not _public(node.name):
            return None
        return _contract_function(node)
    if isinstance(node, ast.ClassDef):
        if not _public(node.name):
            return None
        return _contract_class(node)
    return None


def _contract_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.stmt:
    cloned = copy.deepcopy(node)
    cloned.decorator_list = []
    cloned.body = [ast.Expr(ast.Constant(value=Ellipsis))]
    cloned.type_comment = None
    cloned.args.defaults = [ast.Constant(value=Ellipsis) for _ in cloned.args.defaults]
    cloned.args.kw_defaults = [
        ast.Constant(value=Ellipsis) if default is not None else None
        for default in cloned.args.kw_defaults
    ]
    return cloned


def _contract_class(node: ast.ClassDef) -> ast.ClassDef:
    cloned = copy.deepcopy(node)
    cloned.decorator_list = []
    body: list[ast.stmt] = []
    for statement in cloned.body:
        if isinstance(statement, ast.AnnAssign):
            if isinstance(statement.target, ast.Name) and _public(statement.target.id):
                statement.value = None
                body.append(statement)
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _public(statement.name):
                body.append(_contract_function(statement))
        elif isinstance(statement, ast.ClassDef):
            if _public(statement.name):
                body.append(_contract_class(statement))
    cloned.body = body or [ast.Expr(ast.Constant(value=Ellipsis))]
    return cloned


def _loose_fence_open(content: str) -> tuple[str, str, int, str] | None:
    index = 0
    while index < len(content) and content[index] == " ":
        index += 1
    leading = content[:index]
    parts: list[str] = []
    pos = index
    while pos < len(content):
        if content[pos] == ">":
            if not parts:
                parts.append(leading)
            parts.append("> ")
            pos += 1
            if pos < len(content) and content[pos] in (" ", "\t"):
                pos += 1
            while pos < len(content) and content[pos] in (" ", "\t"):
                pos += 1
            continue
        token = _loose_list_marker(content, pos)
        if token is None:
            break
        if not parts:
            parts.append(leading)
        parts.append(token + " ")
        pos += len(token)
        while pos < len(content) and content[pos] in (" ", "\t"):
            pos += 1
    if pos >= len(content) or content[pos] not in ("`", "~"):
        return None
    marker = content[pos]
    end = pos
    while end < len(content) and content[end] == marker:
        end += 1
    width = end - pos
    if width < 3:
        return None
    trailing = content[end:].strip(" \t")
    if marker == "`" and "`" in trailing:
        return None
    return ("".join(parts) if parts else leading), marker, width, trailing


def _loose_list_marker(content: str, pos: int) -> str | None:
    marker = content[pos]
    if marker in "-+*":
        return marker
    if marker.isascii() and marker.isdigit():
        end = pos
        while (
            end < len(content)
            and content[end].isascii()
            and content[end].isdigit()
            and end - pos < 9
        ):
            end += 1
        if end < len(content) and content[end] in ".)":
            return content[pos : end + 1]
    return None


def _fence_open(line: str) -> tuple[str, int, str | None, int] | None:
    content = _without_line_ending(line)
    indent = len(content) - len(content.lstrip(" "))
    if indent > 3 or indent == len(content):
        return None
    marker = content[indent]
    if marker not in ("`", "~"):
        return None
    end = indent
    while end < len(content) and content[end] == marker:
        end += 1
    width = end - indent
    if width < 3:
        return None
    info = content[end:].strip(" \t")
    if marker == "`" and "`" in info:
        return None
    first_word = _first_info_word(info).casefold() if info else ""
    return marker, width, _LANGUAGE_ALIASES.get(first_word), indent


def _is_closing_fence(line: str, marker: str, minimum_width: int) -> bool:
    content = _without_line_ending(line)
    indent = len(content) - len(content.lstrip(" "))
    if indent > 3 or indent == len(content) or content[indent] != marker:
        return False
    end = indent
    while end < len(content) and content[end] == marker:
        end += 1
    return end - indent >= minimum_width and not content[end:].strip(" \t")


def _first_info_word(info: str) -> str:
    end = len(info)
    for index, char in enumerate(info):
        if char in (" ", "\t"):
            end = index
            break
    return info[:end]


def _fence_line(
    prefix: str,
    marker: str,
    width: int,
    language: str | None,
    ending: str,
) -> str:
    return f"{prefix}{marker * width}{language or ''}{ending}"


def _prefix_block(text: str, prefix: str) -> str:
    if not prefix:
        return text
    return "".join(prefix + line for line in text.splitlines(keepends=True))


def _strip_up_to_spaces(text: str, count: int) -> str:
    index = 0
    while index < count and index < len(text) and text[index] == " ":
        index += 1
    return text[index:]


def _line_ending(line: str) -> str:
    content = _without_line_ending(line)
    return line[len(content) :]


def _parse_line_containers(
    content: str,
    containers: list[_Container],
) -> tuple[list[_Container], int]:
    matched: list[_Container] = []
    pos = 0
    for container in containers:
        kind, width = container
        if kind == "quote":
            next_pos = _consume_quote(content, pos)
        else:
            next_pos = _consume_indent(content, pos, width)
        if next_pos is None:
            break
        matched.append(container)
        pos = next_pos

    while pos < len(content):
        quote_end = _consume_quote(content, pos)
        if quote_end is not None:
            matched.append(("quote", 0))
            pos = quote_end
            continue
        marker = _consume_list_marker(content, pos)
        if marker is not None:
            indent, next_pos = marker
            matched.append(("list", indent))
            pos = next_pos
            continue
        break
    return matched, pos


def _match_containers(content: str, containers: list[_Container]) -> tuple[bool, int]:
    pos = 0
    for kind, width in containers:
        if kind == "quote":
            next_pos = _consume_quote(content, pos)
        else:
            next_pos = _consume_indent(content, pos, width)
        if next_pos is None:
            return False, 0
        pos = next_pos
    return True, pos


def _consume_quote(content: str, pos: int) -> int | None:
    index = pos
    spaces = 0
    while index < len(content) and content[index] == " " and spaces < 3:
        index += 1
        spaces += 1
    if index >= len(content) or content[index] != ">":
        return None
    index += 1
    if index < len(content) and content[index] in (" ", "\t"):
        index += 1
    return index


def _consume_indent(content: str, pos: int, width: int) -> int | None:
    end = pos + width
    if end <= len(content) and content[pos:end] == " " * width:
        return end
    return None


def _consume_list_marker(content: str, pos: int) -> tuple[int, int] | None:
    index = pos
    spaces = 0
    while index < len(content) and content[index] == " " and spaces < 3:
        index += 1
        spaces += 1
    if index >= len(content):
        return None
    marker = content[index]
    if marker in "-+*":
        marker_width = 1
    elif marker.isascii() and marker.isdigit():
        end = index
        while (
            end < len(content)
            and content[end].isascii()
            and content[end].isdigit()
            and end - index < 9
        ):
            end += 1
        if end >= len(content) or content[end] not in ".)":
            return None
        marker_width = end - index + 1
    else:
        return None

    after_marker = index + marker_width
    if after_marker >= len(content):
        padding = 1
    else:
        if content[after_marker] not in (" ", "\t"):
            return None
        end = after_marker
        while end < len(content) and content[end] in (" ", "\t"):
            end += 1
        padding = end - after_marker
        if padding > 4:
            padding = 1
    indent = spaces + marker_width + padding
    return indent, after_marker + padding


def _container_prefix(containers: list[_Container]) -> str:
    parts: list[str] = []
    for kind, width in containers:
        parts.append("> " if kind == "quote" else " " * width)
    return "".join(parts)


def _without_line_ending(line: str) -> str:
    if line.endswith("\r\n"):
        return line[:-2]
    if line.endswith(("\n", "\r")):
        return line[:-1]
    return line
