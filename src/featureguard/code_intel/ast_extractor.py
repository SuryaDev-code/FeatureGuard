"""Pure static AST extractor for FeatureGuard Code Intelligence (M5.3).

Never imports, executes, evaluates, or reloads candidate modules.
"""

import ast
from collections.abc import Mapping
from dataclasses import dataclass

from featureguard.code_intel.config import ScannerLimits
from featureguard.code_intel.models import (
    CodeLocation,
    DependencyEdge,
    DependencyKind,
    EvidenceOrigin,
    FieldRequiredness,
    FileRecord,
    ScanIssue,
    ScanIssueSeverity,
    SchemaEvidence,
    SchemaField,
    SymbolEvidence,
    SymbolKind,
)
from featureguard.code_intel.scanner import ScannedFile, ScanResult


@dataclass(frozen=True)
class ParsedModule:
    """Internal AST and line-buffer record shared with framework route recognition."""

    file_record: FileRecord
    module_name: str
    is_package: bool
    source_text: str
    tree: ast.Module


@dataclass(frozen=True)
class ASTExtractionResult:
    """Immutable output of static AST symbol, import, and schema extraction."""

    symbols: tuple[SymbolEvidence, ...] = ()
    schemas: tuple[SchemaEvidence, ...] = ()
    dependencies: tuple[DependencyEdge, ...] = ()
    issues: tuple[ScanIssue, ...] = ()
    parsed_modules: tuple[ParsedModule, ...] = ()


def module_name_for_path(relative_path: str) -> tuple[str, bool]:
    """Convert a POSIX relative ``.py`` path into ``(module_name, is_package)``."""
    without_ext = relative_path[:-3] if relative_path.endswith(".py") else relative_path
    parts = [part for part in without_ext.split("/") if part]
    if parts and parts[-1] == "__init__":
        pkg_parts = parts[:-1]
        return (".".join(pkg_parts) if pkg_parts else "__init__"), True
    return ".".join(parts), False


def format_ast_expr(
    node: ast.AST | None,
    *,
    max_chars: int = 200,
    max_depth: int = 8,
    _depth: int = 0,
) -> str:
    """Format an AST expression with strict depth and character bounds (no ast.unparse)."""
    if node is None:
        return ""
    if _depth > max_depth:
        return "<expr>"

    def _bound(text: str) -> str:
        if len(text) <= max_chars:
            return text
        if max_chars <= 3:
            return text[:max_chars]
        return f"{text[: max_chars - 3]}..."

    if isinstance(node, ast.Name):
        return _bound(node.id)
    if isinstance(node, ast.Constant):
        return _bound(repr(node.value))
    if isinstance(node, ast.Attribute):
        owner = format_ast_expr(node.value, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
        return _bound(f"{owner}.{node.attr}")
    if isinstance(node, ast.Subscript):
        value = format_ast_expr(node.value, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
        slc = format_ast_expr(node.slice, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
        return _bound(f"{value}[{slc}]")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = format_ast_expr(node.left, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
        right = format_ast_expr(node.right, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
        return _bound(f"{left} | {right}")
    if isinstance(node, ast.Tuple):
        items = ", ".join(
            format_ast_expr(el, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
            for el in node.elts[:8]
        )
        if len(node.elts) > 8:
            items = f"{items}, ..."
        return _bound(f"({items})")
    if isinstance(node, ast.List):
        items = ", ".join(
            format_ast_expr(el, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
            for el in node.elts[:8]
        )
        if len(node.elts) > 8:
            items = f"{items}, ..."
        return _bound(f"[{items}]")
    if isinstance(node, ast.Call):
        func = format_ast_expr(node.func, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
        args = [
            format_ast_expr(a, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
            for a in node.args[:4]
        ]
        if len(node.args) + len(node.keywords) > 4:
            args.append("...")
        return _bound(f"{func}({', '.join(args)})")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        operand = format_ast_expr(node.operand, max_chars=max_chars, max_depth=max_depth, _depth=_depth + 1)
        return _bound(f"-{operand}")
    return "<expr>"


def make_code_location(
    file_record: FileRecord,
    source_lines: list[str],
    node: ast.AST,
    *,
    max_excerpt_chars: int,
) -> CodeLocation:
    """Build a CodeLocation using UTF-8 byte offsets converted accurately to char columns."""
    if not source_lines:
        return CodeLocation(
            relative_path=file_record.relative_path,
            file_sha256=file_record.file_sha256,
            line_start=1,
            line_end=1,
            char_col_start=0,
            char_col_end=0,
            utf8_col_start=0,
            utf8_col_end=0,
            excerpt="",
        )

    line_start = max(1, min(getattr(node, "lineno", 1), len(source_lines)))
    raw_end = getattr(node, "end_lineno", None)
    line_end = max(line_start, min(raw_end if raw_end is not None else line_start, len(source_lines)))

    utf8_col_start = max(0, getattr(node, "col_offset", 0))
    raw_col_end = getattr(node, "end_col_offset", None)
    utf8_col_end = max(0, raw_col_end if raw_col_end is not None else utf8_col_start)

    start_bytes = source_lines[line_start - 1].encode("utf-8")
    end_bytes = source_lines[line_end - 1].encode("utf-8")
    utf8_col_start = min(utf8_col_start, len(start_bytes))
    utf8_col_end = min(utf8_col_end, len(end_bytes))
    if line_start == line_end and utf8_col_end < utf8_col_start:
        utf8_col_end = utf8_col_start

    char_col_start = len(start_bytes[:utf8_col_start].decode("utf-8", errors="replace"))
    char_col_end = len(end_bytes[:utf8_col_end].decode("utf-8", errors="replace"))

    if line_start == line_end:
        excerpt_raw = start_bytes[utf8_col_start:utf8_col_end].decode("utf-8", errors="replace")
    else:
        chunks = [start_bytes[utf8_col_start:]]
        total_bytes = len(chunks[0])
        byte_cap = max_excerpt_chars * 4 + 16
        for idx in range(line_start, line_end - 1):
            if total_bytes >= byte_cap:
                break
            mid = source_lines[idx].encode("utf-8")
            chunks.append(mid)
            total_bytes += len(mid)
        if total_bytes < byte_cap:
            chunks.append(end_bytes[:utf8_col_end])
        excerpt_raw = b"".join(chunks).decode("utf-8", errors="replace")

    if len(excerpt_raw) > max_excerpt_chars:
        if max_excerpt_chars <= 3:
            excerpt = excerpt_raw[:max_excerpt_chars]
        else:
            excerpt = f"{excerpt_raw[: max_excerpt_chars - 3]}..."
    else:
        excerpt = excerpt_raw

    return CodeLocation(
        relative_path=file_record.relative_path,
        file_sha256=file_record.file_sha256,
        line_start=line_start,
        line_end=line_end,
        char_col_start=char_col_start,
        char_col_end=char_col_end,
        utf8_col_start=utf8_col_start,
        utf8_col_end=utf8_col_end,
        excerpt=excerpt,
    )


def _check_ast_limits(tree: ast.AST, limits: ScannerLimits) -> str | None:
    """Enforce post-parse AST node count and depth caps using iterative traversal."""
    stack: list[tuple[ast.AST, int]] = [(tree, 0)]
    node_count = 0
    while stack:
        current, depth = stack.pop()
        node_count += 1
        if node_count > limits.max_ast_nodes:
            return f"AST_NODE_LIMIT_EXCEEDED: exceeded {limits.max_ast_nodes} AST nodes."
        if depth > limits.max_ast_depth:
            return f"AST_DEPTH_LIMIT_EXCEEDED: exceeded AST depth {limits.max_ast_depth}."
        for child in ast.iter_child_nodes(current):
            stack.append((child, depth + 1))
    return None


def _format_function_signature(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    limits: ScannerLimits,
) -> str:
    params: list[str] = []
    all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
    for arg in all_args[:8]:
        if arg.annotation is not None:
            ann = format_ast_expr(arg.annotation, max_chars=limits.max_format_chars)
            params.append(f"{arg.arg}: {ann}")
        else:
            params.append(arg.arg)
    if len(all_args) > 8:
        params.append("...")
    sig = f"({', '.join(params)})"
    if node.returns is not None:
        ret = format_ast_expr(node.returns, max_chars=limits.max_format_chars)
        sig = f"{sig} -> {ret}"
    if len(sig) > limits.max_format_chars:
        return f"{sig[: max(0, limits.max_format_chars - 3)]}..."
    return sig


def _resolve_import_target(
    module_name: str,
    is_package: bool,
    target: str | None,
    level: int,
) -> str:
    if level == 0:
        return target or ""
    parts = [] if module_name == "__init__" else module_name.split(".")
    if not is_package and parts:
        parts = parts[:-1]
    up = level - 1
    if up > len(parts):
        base_parts: list[str] = []
    elif up > 0:
        base_parts = parts[: len(parts) - up]
    else:
        base_parts = parts
    if target:
        return ".".join([*base_parts, target]) if base_parts else target
    return ".".join(base_parts) if base_parts else "<relative>"


def _is_optional_annotation(node: ast.AST | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Subscript):
        base = format_ast_expr(node.value, max_chars=64, max_depth=4)
        if base in {"Optional", "typing.Optional"}:
            return True
        if base in {"Union", "typing.Union"} and isinstance(node.slice, ast.Tuple):
            return any(
                isinstance(el, ast.Constant) and el.value is None
                for el in node.slice.elts
            )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        if isinstance(node.left, ast.Constant) and node.left.value is None:
            return True
        if isinstance(node.right, ast.Constant) and node.right.value is None:
            return True
        return _is_optional_annotation(node.left) or _is_optional_annotation(node.right)
    return False


def _is_field_call(
    node: ast.AST,
    field_names: set[str],
    pydantic_aliases: set[str],
) -> bool:
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Name):
        return node.func.id in field_names
    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
        return node.func.value.id in pydantic_aliases and node.func.attr == "Field"
    return False


def _classify_schema_field(
    stmt: ast.AnnAssign,
    *,
    has_external_base: bool,
    field_names: set[str],
    pydantic_aliases: set[str],
    limits: ScannerLimits,
) -> SchemaField | None:
    if not isinstance(stmt.target, ast.Name):
        return None
    ann_str = format_ast_expr(stmt.annotation, max_chars=limits.max_format_chars)
    optional_ann = _is_optional_annotation(stmt.annotation)

    if stmt.value is None:
        req = (
            FieldRequiredness.UNDETERMINED
            if (has_external_base or optional_ann)
            else FieldRequiredness.REQUIRED
        )
        return SchemaField(
            name=stmt.target.id,
            type_annotation=ann_str,
            requiredness=req,
            default_present=False,
            has_default_factory=False,
        )

    if _is_field_call(stmt.value, field_names, pydantic_aliases):
        call = stmt.value
        assert isinstance(call, ast.Call)
        if any(isinstance(a, ast.Starred) for a in call.args) or any(
            kw.arg is None for kw in call.keywords
        ):
            return SchemaField(
                name=stmt.target.id,
                type_annotation=ann_str,
                requiredness=FieldRequiredness.UNDETERMINED,
            )
        kw_map = {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}
        if "default_factory" in kw_map:
            return SchemaField(
                name=stmt.target.id,
                type_annotation=ann_str,
                requiredness=FieldRequiredness.OPTIONAL,
                default_present=True,
                has_default_factory=True,
            )
        if "default" in kw_map:
            is_ellipsis = (
                isinstance(kw_map["default"], ast.Constant)
                and kw_map["default"].value is Ellipsis
            )
            return SchemaField(
                name=stmt.target.id,
                type_annotation=ann_str,
                requiredness=(
                    FieldRequiredness.REQUIRED if is_ellipsis else FieldRequiredness.OPTIONAL
                ),
                default_present=not is_ellipsis,
            )
        if call.args:
            first = call.args[0]
            is_ellipsis = isinstance(first, ast.Constant) and first.value is Ellipsis
            return SchemaField(
                name=stmt.target.id,
                type_annotation=ann_str,
                requiredness=(
                    FieldRequiredness.REQUIRED if is_ellipsis else FieldRequiredness.OPTIONAL
                ),
                default_present=not is_ellipsis,
            )
        req = (
            FieldRequiredness.UNDETERMINED
            if (has_external_base or optional_ann)
            else FieldRequiredness.REQUIRED
        )
        return SchemaField(
            name=stmt.target.id,
            type_annotation=ann_str,
            requiredness=req,
        )

    return SchemaField(
        name=stmt.target.id,
        type_annotation=ann_str,
        requiredness=FieldRequiredness.OPTIONAL,
        default_present=True,
        has_default_factory=False,
    )


def _collect_internal_module_prefixes(scanned_files: tuple[ScannedFile, ...]) -> set[str]:
    prefixes: set[str] = set()
    for sf in scanned_files:
        mod_name, _ = module_name_for_path(sf.file_record.relative_path)
        if mod_name and mod_name != "__init__":
            parts = mod_name.split(".")
            for idx in range(1, len(parts) + 1):
                prefixes.add(".".join(parts[:idx]))
    return prefixes


def _extract_module(
    scanned: ScannedFile,
    tree: ast.Module,
    module_name: str,
    is_package: bool,
    internal_prefixes: set[str],
    limits: ScannerLimits,
) -> tuple[
    list[SymbolEvidence],
    list[SchemaEvidence],
    list[DependencyEdge],
]:
    lines = scanned.source_text.splitlines(keepends=True)
    symbols: list[SymbolEvidence] = []
    schemas: list[SchemaEvidence] = []
    dependencies: list[DependencyEdge] = []

    pydantic_base_names: set[str] = set()
    pydantic_aliases: set[str] = set()
    field_names: set[str] = set()

    symbols.append(
        SymbolEvidence(
            symbol_id=f"{module_name}:module",
            module_name=module_name,
            name=module_name.split(".")[-1],
            qualified_name=module_name,
            kind=SymbolKind.MODULE,
            signature="",
            location=make_code_location(
                scanned.file_record, lines, tree, max_excerpt_chars=limits.max_excerpt_chars
            ),
        )
    )

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                if alias.name == "pydantic":
                    pydantic_aliases.add(local_name)
                target_root = alias.name.split(".")[0]
                dependencies.append(
                    DependencyEdge(
                        source_module=module_name,
                        target_module=alias.name,
                        imported_names=(alias.name,),
                        is_internal=(alias.name in internal_prefixes or target_root in internal_prefixes),
                        location=make_code_location(
                            scanned.file_record,
                            lines,
                            node,
                            max_excerpt_chars=limits.max_excerpt_chars,
                        ),
                        kind=DependencyKind.IMPORT,
                        origin=EvidenceOrigin.OBSERVED_FACT,
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            target = _resolve_import_target(module_name, is_package, node.module, node.level)
            if node.module == "pydantic":
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    if alias.name == "BaseModel":
                        pydantic_base_names.add(local_name)
                    elif alias.name == "Field":
                        field_names.add(local_name)
            dependencies.append(
                DependencyEdge(
                    source_module=module_name,
                    target_module=target,
                    imported_names=tuple(alias.name for alias in node.names),
                    is_internal=(target in internal_prefixes or target.split(".")[0] in internal_prefixes),
                    location=make_code_location(
                        scanned.file_record,
                        lines,
                        node,
                        max_excerpt_chars=limits.max_excerpt_chars,
                    ),
                    kind=DependencyKind.IMPORT,
                    origin=EvidenceOrigin.OBSERVED_FACT,
                )
            )

    def _is_pydantic_base_expr(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id in pydantic_base_names
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            return expr.value.id in pydantic_aliases and expr.attr == "BaseModel"
        return False

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = (
                SymbolKind.ASYNC_FUNCTION
                if isinstance(node, ast.AsyncFunctionDef)
                else SymbolKind.FUNCTION
            )
            qual = f"{module_name}.{node.name}"
            symbols.append(
                SymbolEvidence(
                    symbol_id=f"{qual}:{node.lineno}",
                    module_name=module_name,
                    name=node.name,
                    qualified_name=qual,
                    kind=kind,
                    signature=_format_function_signature(node, limits),
                    location=make_code_location(
                        scanned.file_record,
                        lines,
                        node,
                        max_excerpt_chars=limits.max_excerpt_chars,
                    ),
                    decorators=tuple(
                        format_ast_expr(d, max_chars=limits.max_format_chars)
                        for d in node.decorator_list
                    ),
                )
            )
        elif isinstance(node, ast.ClassDef):
            cls_qual = f"{module_name}.{node.name}"
            base_names = tuple(
                format_ast_expr(b, max_chars=limits.max_format_chars) for b in node.bases
            )
            symbols.append(
                SymbolEvidence(
                    symbol_id=f"{cls_qual}:{node.lineno}",
                    module_name=module_name,
                    name=node.name,
                    qualified_name=cls_qual,
                    kind=SymbolKind.CLASS,
                    signature=f"({', '.join(base_names)})" if base_names else "",
                    location=make_code_location(
                        scanned.file_record,
                        lines,
                        node,
                        max_excerpt_chars=limits.max_excerpt_chars,
                    ),
                    decorators=tuple(
                        format_ast_expr(d, max_chars=limits.max_format_chars)
                        for d in node.decorator_list
                    ),
                )
            )

            confirmed_pydantic = any(_is_pydantic_base_expr(b) for b in node.bases)
            has_external_base = any(not _is_pydantic_base_expr(b) for b in node.bases)
            if not confirmed_pydantic:
                pydantic_base_names.discard(node.name)
            if confirmed_pydantic:
                pydantic_base_names.add(node.name)
                fields: list[SchemaField] = []
                for stmt in node.body:
                    if isinstance(stmt, ast.AnnAssign):
                        fld = _classify_schema_field(
                            stmt,
                            has_external_base=has_external_base,
                            field_names=field_names,
                            pydantic_aliases=pydantic_aliases,
                            limits=limits,
                        )
                        if fld is not None:
                            fields.append(fld)
                schemas.append(
                    SchemaEvidence(
                        schema_id=f"{cls_qual}:schema",
                        name=node.name,
                        base_classes=base_names,
                        fields=tuple(fields),
                        location=make_code_location(
                            scanned.file_record,
                            lines,
                            node,
                            max_excerpt_chars=limits.max_excerpt_chars,
                        ),
                    )
                )

            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    m_kind = (
                        SymbolKind.ASYNC_METHOD
                        if isinstance(stmt, ast.AsyncFunctionDef)
                        else SymbolKind.METHOD
                    )
                    m_qual = f"{cls_qual}.{stmt.name}"
                    symbols.append(
                        SymbolEvidence(
                            symbol_id=f"{m_qual}:{stmt.lineno}",
                            module_name=module_name,
                            name=stmt.name,
                            qualified_name=m_qual,
                            kind=m_kind,
                            signature=_format_function_signature(stmt, limits),
                            location=make_code_location(
                                scanned.file_record,
                                lines,
                                stmt,
                                max_excerpt_chars=limits.max_excerpt_chars,
                            ),
                            decorators=tuple(
                                format_ast_expr(d, max_chars=limits.max_format_chars)
                                for d in stmt.decorator_list
                            ),
                        )
                    )

    return symbols, schemas, dependencies


def extract_ast_evidence(
    scan_result: ScanResult,
    limits: ScannerLimits | None = None,
) -> ASTExtractionResult:
    """Statically parse and extract symbols, imports, and schemas from ScanResult."""
    active_limits = limits if limits is not None else ScannerLimits()
    if not isinstance(active_limits, ScannerLimits):
        raise ValueError("limits must be a ScannerLimits instance.")

    internal_prefixes = _collect_internal_module_prefixes(scan_result.scanned_files)
    all_symbols: list[SymbolEvidence] = []
    all_schemas: list[SchemaEvidence] = []
    all_deps: list[DependencyEdge] = []
    all_issues: list[ScanIssue] = list(scan_result.issues)
    parsed_modules: list[ParsedModule] = []

    for scanned in scan_result.scanned_files:
        rel_path = scanned.file_record.relative_path
        try:
            tree = ast.parse(scanned.source_text, filename=rel_path, type_comments=False)
        except (SyntaxError, RecursionError, MemoryError, ValueError) as exc:
            all_issues.append(
                ScanIssue(
                    relative_path=rel_path,
                    code="SYNTAX_ERROR" if isinstance(exc, SyntaxError) else "AST_PARSE_ERROR",
                    severity=ScanIssueSeverity.ERROR,
                    message=f"AST parse failed ({type(exc).__name__}).",
                )
            )
            continue

        limit_error = _check_ast_limits(tree, active_limits)
        if limit_error is not None:
            all_issues.append(
                ScanIssue(
                    relative_path=rel_path,
                    code="AST_LIMIT_EXCEEDED",
                    severity=ScanIssueSeverity.SKIPPED,
                    message=limit_error,
                )
            )
            continue

        module_name, is_package = module_name_for_path(rel_path)
        syms, schms, deps = _extract_module(
            scanned,
            tree,
            module_name,
            is_package,
            internal_prefixes,
            active_limits,
        )
        all_symbols.extend(syms)
        all_schemas.extend(schms)
        all_deps.extend(deps)
        parsed_modules.append(
            ParsedModule(
                file_record=scanned.file_record,
                module_name=module_name,
                is_package=is_package,
                source_text=scanned.source_text,
                tree=tree,
            )
        )

    return ASTExtractionResult(
        symbols=tuple(all_symbols),
        schemas=tuple(all_schemas),
        dependencies=tuple(all_deps),
        issues=tuple(all_issues),
        parsed_modules=tuple(parsed_modules),
    )
