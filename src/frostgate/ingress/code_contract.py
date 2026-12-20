"""Opt-in reduction of fenced code to public Python interface contracts.

This helper is disabled by default. When enabled, fenced Python blocks are
replaced by public declarations only: function bodies, defaults, comments,
docstrings, imports, decorators, and private declarations are removed. Other
languages, malformed/oversized blocks, and unterminated fences are replaced by
an omission marker instead of being forwarded unchanged.

Only fenced Markdown code is considered. Prose, inline code, and unfenced source
are not detected. The output is a non-runnable summary, not an equivalence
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
    while index < len(lines):
        opening = _fence_open(lines[index])
        if opening is None:
            output.append(lines[index])
            index += 1
            continue

        marker, width, language = opening
        close_index = index + 1
        while close_index < len(lines) and not _is_closing_fence(lines[close_index], marker, width):
            close_index += 1

        output.append(lines[index])
        if close_index == len(lines):
            # Fail closed: everything after an unterminated fence is its body.
            if not lines[index].endswith(("\n", "\r")):
                output.append("\n")
            output.append(OMITTED_CODE_BLOCK + "\n")
            total += 1
            break

        body = "".join(lines[index + 1 : close_index])
        transformed, changed = _contract_body(body, language)
        output.append(transformed)
        total += changed
        output.append(lines[close_index])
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


def _fence_open(line: str) -> tuple[str, int, str | None] | None:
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
    info = content[end:].strip()
    if marker == "`" and "`" in info:
        return None
    first_word = info.split(None, 1)[0].casefold() if info else ""
    return marker, width, _LANGUAGE_ALIASES.get(first_word)


def _is_closing_fence(line: str, marker: str, minimum_width: int) -> bool:
    content = _without_line_ending(line)
    indent = len(content) - len(content.lstrip(" "))
    if indent > 3 or indent == len(content) or content[indent] != marker:
        return False
    end = indent
    while end < len(content) and content[end] == marker:
        end += 1
    return end - indent >= minimum_width and not content[end:].strip()


def _without_line_ending(line: str) -> str:
    if line.endswith("\r\n"):
        return line[:-2]
    if line.endswith(("\n", "\r")):
        return line[:-1]
    return line
