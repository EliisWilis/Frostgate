"""Opt-in reduction of fenced code to public interface contracts.

This helper is disabled by default. When enabled, fenced Python blocks are
reduced with the standard-library AST, and fenced JavaScript, TypeScript, TSX,
Go, and C blocks are reduced with tree-sitter grammars installed as core
dependencies. Function bodies, defaults, comments, docstrings, imports,
decorators, initializers, and private/unexported declarations are removed.
Other languages, malformed/oversized blocks, and unterminated fences are
replaced by an omission marker instead of being forwarded unchanged.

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
import importlib
from typing import Any, Final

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
    "js": "javascript",
    "javascript": "javascript",
    "jsx": "javascript",
    "mjs": "javascript",
    "cjs": "javascript",
    "ts": "typescript",
    "typescript": "typescript",
    "mts": "typescript",
    "cts": "typescript",
    "tsx": "tsx",
    "go": "go",
    "golang": "go",
    "c": "c",
    "h": "c",
}
_PARSER_SPECS = {
    "javascript": ("tree_sitter_javascript", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx"),
    "go": ("tree_sitter_go", "language"),
    "c": ("tree_sitter_c", "language"),
}
_TREE_SITTER_LANGUAGES = frozenset(_PARSER_SPECS)
_Container = tuple[str, int]


def contract_only_code_blocks(text: str, enabled: bool = False) -> tuple[str, int]:
    """Reduce fenced code blocks to public contracts when enabled.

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
    if language == "python":
        contract = _python_contract(source)
    elif isinstance(language, str) and language in _TREE_SITTER_LANGUAGES:
        contract = _tree_sitter_contract(source, language)
    else:
        return OMITTED_CODE_BLOCK + "\n", 1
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


def _make_parser(language: str) -> Any | None:
    spec = _PARSER_SPECS.get(language)
    if spec is None:
        return None
    module_name, language_function = spec
    try:
        import tree_sitter

        grammar_module = importlib.import_module(module_name)
        grammar = getattr(grammar_module, language_function)()
        language_object = tree_sitter.Language(grammar)
        try:
            return tree_sitter.Parser(language_object)
        except TypeError:
            parser = tree_sitter.Parser()
            if hasattr(parser, "set_language"):
                parser.set_language(language_object)
            else:
                parser.language = language_object
            return parser
    except Exception:
        return None


def _tree_sitter_contract(source: str, language: str) -> str | None:
    parser = _make_parser(language)
    if parser is None:
        return None
    try:
        data = source.encode("utf-8")
        tree = parser.parse(data)
        root = tree.root_node
        if root.has_error:
            return None
        if language in ("javascript", "typescript", "tsx"):
            return _js_contract(root, data)
        if language == "go":
            return _go_contract(root, data)
        return _c_contract(root, data)
    except Exception:
        return None


def _node_text(node: Any, data: bytes) -> str:
    return data[node.start_byte : node.end_byte].decode("utf-8")


def _collect_skip_ranges(node: Any, skip_decorators: bool = False) -> list[tuple[int, int, str]]:
    ranges: list[tuple[int, int, str]] = []
    stack = list(node.children)
    while stack:
        current = stack.pop()
        if current.type == "comment":
            ranges.append((current.start_byte, current.end_byte, " "))
            continue
        if skip_decorators and current.type == "decorator":
            ranges.append((current.start_byte, current.end_byte, ""))
            continue
        stack.extend(current.children)
    return ranges


def _non_overlapping(
    edits: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    kept: list[tuple[int, int, str]] = []
    last_end = -1
    for start, end, replacement in sorted(edits, key=lambda item: (item[0], -(item[1] - item[0]))):
        if start < last_end:
            continue
        kept.append((start, end, replacement))
        last_end = end
    return kept


def _slice_clean(
    node: Any,
    data: bytes,
    *,
    end_byte: int | None = None,
    skip_decorators: bool = False,
    edits: list[tuple[int, int, str]] | None = None,
) -> str:
    start = node.start_byte
    end = node.end_byte if end_byte is None else end_byte
    ranges = [
        item
        for item in _collect_skip_ranges(node, skip_decorators)
        if start <= item[0] and item[1] <= end
    ]
    if edits:
        ranges.extend(item for item in edits if start <= item[0] and item[1] <= end)
    chunk = data[start:end]
    for edit_start, edit_end, replacement in reversed(_non_overlapping(ranges)):
        chunk = (
            chunk[: edit_start - start] + replacement.encode("utf-8") + chunk[edit_end - start :]
        )
    return _squash_ws(chunk.decode("utf-8"))


def _squash_ws(text: str) -> str:
    output: list[str] = []
    index = 0
    quote: str | None = None
    while index < len(text):
        char = text[index]
        if quote is not None:
            output.append(char)
            if char == "\\" and index + 1 < len(text):
                output.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if char in "\"'`":
            quote = char
            output.append(char)
            index += 1
            continue
        if char.isspace():
            while index < len(text) and text[index].isspace():
                index += 1
            if output and output[-1] != " ":
                output.append(" ")
            continue
        output.append(char)
        index += 1
    return "".join(output).strip()


def _js_default_edits(node: Any, data: bytes) -> list[tuple[int, int, str]]:
    edits: list[tuple[int, int, str]] = []
    stack = list(node.children)
    while stack:
        current = stack.pop()
        if current.type == "assignment_pattern":
            right = current.child_by_field_name("right")
            if right is not None:
                edits.append((right.start_byte, right.end_byte, "..."))
                continue
        elif current.type in ("required_parameter", "optional_parameter"):
            if any(
                item.type == "accessibility_modifier"
                and _node_text(item, data) in ("private", "protected")
                for item in current.children
            ):
                edits.append((current.start_byte, current.end_byte, "..."))
                continue
            value = current.child_by_field_name("value")
            if value is not None:
                edits.append((value.start_byte, value.end_byte, "..."))
        stack.extend(current.children)
    return edits


def _js_contract(root: Any, data: bytes) -> str:
    declarations: list[str] = []
    for child in root.children:
        if child.type != "export_statement":
            continue
        declaration = child.child_by_field_name("declaration")
        if declaration is None:
            continue
        prefix = _slice_clean(
            child,
            data,
            end_byte=declaration.start_byte,
            skip_decorators=True,
        )
        for rendered in _js_declaration(declaration, data, prefix):
            declarations.append(rendered)
    return "\n".join(declarations)


def _js_declaration(node: Any, data: bytes, prefix: str) -> list[str]:
    if node.type in ("function_declaration", "generator_function_declaration"):
        return [f"{prefix} {_js_function(node, data)}"]
    if node.type in ("function_signature",):
        return [f"{prefix} {_slice_clean(node, data, skip_decorators=True)}"]
    if node.type in ("class_declaration", "abstract_class_declaration"):
        return [f"{prefix} {_js_class(node, data)}"]
    if node.type in ("interface_declaration", "type_alias_declaration"):
        return [f"{prefix} {_slice_clean(node, data)}"]
    if node.type == "enum_declaration":
        rendered = _js_enum(node, data)
        return [f"{prefix} {rendered}"] if rendered else []
    if node.type in ("lexical_declaration", "variable_declaration"):
        return _ts_variables(node, data, prefix)
    return []


def _js_function(node: Any, data: bytes) -> str:
    body = node.child_by_field_name("body")
    edits = _js_default_edits(node, data)
    if body is None:
        return _slice_clean(node, data, skip_decorators=True, edits=edits)
    prefix = _slice_clean(
        node,
        data,
        end_byte=body.start_byte,
        skip_decorators=True,
        edits=edits,
    )
    return f"{prefix} {{ ... }}"


def _js_member_is_private(node: Any, data: bytes) -> bool:
    for child in node.children:
        if child.type == "accessibility_modifier" and _node_text(child, data) in (
            "private",
            "protected",
        ):
            return True
    name = node.child_by_field_name("name") or node.child_by_field_name("property")
    if name is None:
        return False
    return _node_text(name, data).startswith(("#", "_"))


def _js_class(node: Any, data: bytes) -> str:
    body = node.child_by_field_name("body")
    if body is None:
        return _slice_clean(node, data, skip_decorators=True)
    header = _slice_clean(node, data, end_byte=body.start_byte, skip_decorators=True)
    members: list[str] = []
    for child in body.children:
        if child.type not in (
            "method_definition",
            "field_definition",
            "public_field_definition",
            "abstract_method_signature",
            "method_signature",
        ):
            continue
        rendered = _js_member(child, data)
        if rendered:
            members.append(rendered)
    if not members:
        return f"{header} {{ }}"
    joined = "\n".join("  " + member for member in members)
    return f"{header} {{\n{joined}\n}}"


def _js_member(node: Any, data: bytes) -> str | None:
    if _js_member_is_private(node, data):
        return None
    edits = _js_default_edits(node, data)
    body = node.child_by_field_name("body")
    if body is not None:
        prefix = _slice_clean(
            node,
            data,
            end_byte=body.start_byte,
            skip_decorators=True,
            edits=edits,
        )
        return f"{prefix} {{ ... }}"
    if node.type in ("field_definition", "public_field_definition"):
        value = node.child_by_field_name("value")
        if value is not None:
            prefix = _slice_clean(
                node,
                data,
                end_byte=value.start_byte,
                skip_decorators=True,
            )
            if prefix.endswith("="):
                prefix = prefix[:-1].rstrip()
            return f"{prefix};"
        return f"{_slice_clean(node, data, skip_decorators=True)};"
    return f"{_slice_clean(node, data, skip_decorators=True, edits=edits)};"


def _ts_variables(node: Any, data: bytes, prefix: str) -> list[str]:
    kind = _node_text(node.children[0], data) if node.children else ""
    if kind not in ("const", "let", "var"):
        return []
    declarations: list[str] = []
    for child in node.children:
        if child.type != "variable_declarator":
            continue
        name = child.child_by_field_name("name")
        type_node = child.child_by_field_name("type")
        if name is None or type_node is None:
            continue
        declarations.append(
            f"{prefix} {kind} {_slice_clean(name, data)}{_slice_clean(type_node, data)};"
        )
    return declarations


def _js_enum(node: Any, data: bytes) -> str:
    name = node.child_by_field_name("name")
    body = node.child_by_field_name("body")
    if name is None or body is None:
        return ""
    members: list[str] = []
    for child in body.children:
        if child.type == "enum_assignment":
            member = child.child_by_field_name("name")
            if member is None and child.children:
                member = child.children[0]
            if member is not None:
                members.append(_node_text(member, data))
        elif child.type in ("property_identifier", "identifier"):
            members.append(_node_text(child, data))
    if not members:
        return ""
    return f"enum {_node_text(name, data)} {{ {', '.join(members)} }}"


def _go_exported(name: str) -> bool:
    return bool(name) and name[0].isupper()


def _go_contract(root: Any, data: bytes) -> str:
    declarations: list[str] = []
    for child in root.children:
        if child.type in ("function_declaration", "method_declaration"):
            name = child.child_by_field_name("name")
            if name is not None and _go_exported(_node_text(name, data)):
                declarations.append(_go_function(child, data))
        elif child.type == "type_declaration":
            declarations.extend(_go_types(child, data))
        elif child.type in ("const_declaration", "var_declaration"):
            declarations.extend(_go_values(child, data))
    return "\n".join(declarations)


def _go_function(node: Any, data: bytes) -> str:
    body = node.child_by_field_name("body")
    if body is None:
        return _slice_clean(node, data)
    prefix = _slice_clean(node, data, end_byte=body.start_byte)
    return f"{prefix} {{ ... }}"


def _go_types(node: Any, data: bytes) -> list[str]:
    declarations: list[str] = []
    for child in node.children:
        if child.type not in ("type_spec", "type_alias"):
            continue
        name_node = child.child_by_field_name("name")
        if name_node is None or not _go_exported(_node_text(name_node, data)):
            continue
        name = _node_text(name_node, data)
        if child.type == "type_alias":
            declarations.append(f"type {_slice_clean(child, data)}")
            continue
        type_node = child.child_by_field_name("type")
        if type_node is None:
            continue
        if type_node.type == "struct_type":
            declarations.append(_go_struct(name, type_node, data))
        elif type_node.type == "interface_type":
            declarations.append(_go_interface(name, type_node, data))
        else:
            declarations.append(f"type {name} {_slice_clean(type_node, data)}")
    return declarations


def _go_struct(name: str, type_node: Any, data: bytes) -> str:
    fields: list[str] = []
    for child in type_node.children:
        if child.type != "field_declaration_list":
            continue
        for field in child.children:
            if field.type != "field_declaration":
                continue
            field_type = field.child_by_field_name("type")
            if field_type is None:
                continue
            names = [
                _node_text(item, data)
                for item in field.children
                if item.type == "field_identifier" and _go_exported(_node_text(item, data))
            ]
            if names:
                fields.append(f"{', '.join(names)} {_slice_clean(field_type, data)}")
                continue
            tag = field.child_by_field_name("tag")
            raw = _slice_clean(
                field,
                data,
                end_byte=tag.start_byte if tag is not None else None,
            )
            base = raw.lstrip("*").rsplit(".", 1)[-1]
            if _go_exported(base):
                fields.append(raw)
    if not fields:
        return f"type {name} struct {{}}"
    joined = "\n".join("  " + item for item in fields)
    return f"type {name} struct {{\n{joined}\n}}"


def _go_interface(name: str, type_node: Any, data: bytes) -> str:
    members: list[str] = []
    for child in type_node.children:
        if child.type == "method_elem":
            method_name = child.child_by_field_name("name")
            if method_name is not None and _go_exported(_node_text(method_name, data)):
                members.append(_slice_clean(child, data))
        elif child.type == "type_elem":
            raw = _slice_clean(child, data)
            base = raw.lstrip("*").rsplit(".", 1)[-1]
            if _go_exported(base):
                members.append(raw)
    if not members:
        return f"type {name} interface {{}}"
    joined = "\n".join("  " + item for item in members)
    return f"type {name} interface {{\n{joined}\n}}"


def _go_values(node: Any, data: bytes) -> list[str]:
    kind = "const" if node.type == "const_declaration" else "var"
    spec_type = "const_spec" if kind == "const" else "var_spec"
    declarations: list[str] = []
    stack = list(reversed(node.children))
    while stack:
        current = stack.pop()
        if current.type == spec_type:
            type_node = current.child_by_field_name("type")
            if type_node is None:
                continue
            names = [
                _node_text(item, data)
                for item in current.children
                if item.type == "identifier" and _go_exported(_node_text(item, data))
            ]
            if names:
                declarations.append(f"{kind} {', '.join(names)} {_slice_clean(type_node, data)}")
            continue
        stack.extend(reversed(current.children))
    return declarations


def _c_static(node: Any, data: bytes) -> bool:
    return any(
        child.type == "storage_class_specifier" and "static" in _node_text(child, data).split()
        for child in node.children
    )


def _has_descendant(node: Any, node_type: str) -> bool:
    stack = list(node.children)
    while stack:
        current = stack.pop()
        if current.type == node_type:
            return True
        stack.extend(current.children)
    return False


def _c_enum_members(node: Any, data: bytes) -> list[str]:
    body = node.child_by_field_name("body")
    if body is None:
        return []
    members: list[str] = []
    for child in body.children:
        if child.type != "enumerator":
            continue
        name = child.child_by_field_name("name")
        if name is None and child.children:
            name = child.children[0]
        if name is not None:
            members.append(_node_text(name, data))
    return members


def _c_enum_edits(node: Any, data: bytes) -> list[tuple[int, int, str]]:
    edits: list[tuple[int, int, str]] = []
    stack = list(node.children)
    while stack:
        current = stack.pop()
        if current.type == "enumerator":
            name = current.child_by_field_name("name")
            if name is None and current.children:
                name = current.children[0]
            if name is not None:
                edits.append((current.start_byte, current.end_byte, _node_text(name, data)))
            continue
        stack.extend(current.children)
    return edits


def _c_contract(root: Any, data: bytes) -> str:
    declarations: list[str] = []
    for child in root.children:
        if child.type == "function_definition":
            if _c_static(child, data):
                continue
            body = child.child_by_field_name("body")
            if body is None:
                continue
            prefix = _slice_clean(child, data, end_byte=body.start_byte)
            declarations.append(f"{prefix} {{ ... }}")
        elif child.type == "declaration":
            if _c_static(child, data):
                continue
            if _has_descendant(child, "function_declarator") and not _has_descendant(
                child, "init_declarator"
            ):
                declarations.append(_slice_clean(child, data))
        elif child.type in ("struct_specifier", "union_specifier"):
            name = child.child_by_field_name("name")
            if name is None:
                continue
            declarations.append(_slice_clean(child, data, edits=_c_enum_edits(child, data)) + ";")
        elif child.type == "enum_specifier":
            name = child.child_by_field_name("name")
            if name is None:
                continue
            members = _c_enum_members(child, data)
            declarations.append(f"enum {_node_text(name, data)} {{ {', '.join(members)} }};")
        elif child.type == "type_definition":
            declarations.append(_slice_clean(child, data, edits=_c_enum_edits(child, data)))
    return "\n".join(declarations)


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
