"""Static FastAPI and Flask route recognizer for FeatureGuard Code Intelligence (M5.3).

Never imports or executes candidate modules. Requires static import plus
constructor/receiver evidence before classifying a route as FastAPI or Flask.
"""

import ast
from collections.abc import Mapping
from dataclasses import dataclass

from featureguard.code_intel.ast_extractor import (
    ASTExtractionResult,
    ParsedModule,
    _resolve_import_target,
    format_ast_expr,
    make_code_location,
)
from featureguard.code_intel.config import ScannerLimits
from featureguard.code_intel.models import (
    EvidenceOrigin,
    FrameworkKind,
    RouteEvidence,
    ScanIssue,
    ScanIssueSeverity,
)


_FASTAPI_METHOD_DECORATORS = frozenset(
    {"get", "post", "put", "patch", "delete", "options", "head"}
)
_FLASK_METHOD_DECORATORS = frozenset({"get", "post", "put", "patch", "delete"})
_ROUTE_LIKE_DECORATORS = _FASTAPI_METHOD_DECORATORS | frozenset({"route", "api_route"})


@dataclass(frozen=True)
class RouteExtractionResult:
    """Immutable result of static framework route recognition."""

    routes: tuple[RouteEvidence, ...] = ()
    issues: tuple[ScanIssue, ...] = ()


@dataclass(frozen=True)
class _ReceiverBinding:
    module_name: str
    var_name: str
    framework: FrameworkKind
    kind: str  # "app" | "router" | "blueprint"
    prefix: str | None  # None when dynamic/non-literal
    is_dynamic_prefix: bool = False


@dataclass
class _ModuleFrameworkContext:
    module: ParsedModule
    fastapi_app_ctors: set[str]
    fastapi_router_ctors: set[str]
    fastapi_aliases: set[str]
    flask_app_ctors: set[str]
    flask_bp_ctors: set[str]
    flask_aliases: set[str]
    direct_imports: dict[str, tuple[str, str]]  # local_name -> (target_module, orig_name)
    receivers: dict[str, _ReceiverBinding]


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_int(node: ast.AST | None) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    return None


def _join_url_paths(prefix: str, route_path: str) -> str:
    if route_path == "<dynamic>":
        return "<dynamic>"
    clean_prefix = prefix.rstrip("/")
    if not route_path:
        return clean_prefix or "/"
    clean_route = route_path if route_path.startswith("/") else f"/{route_path}"
    if not clean_prefix:
        return clean_route
    return f"{clean_prefix}{clean_route}"


def _build_module_context(mod: ParsedModule) -> _ModuleFrameworkContext:
    ctx = _ModuleFrameworkContext(
        module=mod,
        fastapi_app_ctors=set(),
        fastapi_router_ctors=set(),
        fastapi_aliases=set(),
        flask_app_ctors=set(),
        flask_bp_ctors=set(),
        flask_aliases=set(),
        direct_imports={},
        receivers={},
    )

    for node in mod.tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.name == "fastapi":
                    ctx.fastapi_aliases.add(local)
                elif alias.name == "flask":
                    ctx.flask_aliases.add(local)
        elif isinstance(node, ast.ImportFrom):
            target = _resolve_import_target(
                mod.module_name, mod.is_package, node.module, node.level
            )
            for alias in node.names:
                local = alias.asname or alias.name
                ctx.direct_imports[local] = (target, alias.name)
                if node.module == "fastapi":
                    if alias.name == "FastAPI":
                        ctx.fastapi_app_ctors.add(local)
                    elif alias.name == "APIRouter":
                        ctx.fastapi_router_ctors.add(local)
                elif node.module == "flask":
                    if alias.name == "Flask":
                        ctx.flask_app_ctors.add(local)
                    elif alias.name == "Blueprint":
                        ctx.flask_bp_ctors.add(local)

    for node in mod.tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(
            node.targets[0], ast.Name
        ):
            var_name = node.targets[0].id
            call = node.value
            if not isinstance(call, ast.Call):
                continue
            binding = _classify_constructor_call(mod.module_name, var_name, call, ctx)
            if binding is not None:
                ctx.receivers[var_name] = binding

    return ctx


def _match_ctor_name(call: ast.Call, direct_names: set[str], mod_aliases: set[str], attr: str) -> bool:
    if isinstance(call.func, ast.Name):
        return call.func.id in direct_names
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        return call.func.value.id in mod_aliases and call.func.attr == attr
    return False


def _extract_kw(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _classify_constructor_call(
    module_name: str,
    var_name: str,
    call: ast.Call,
    ctx: _ModuleFrameworkContext,
) -> _ReceiverBinding | None:
    if _match_ctor_name(call, ctx.fastapi_app_ctors, ctx.fastapi_aliases, "FastAPI"):
        return _ReceiverBinding(module_name, var_name, FrameworkKind.FASTAPI, "app", "")
    if _match_ctor_name(call, ctx.fastapi_router_ctors, ctx.fastapi_aliases, "APIRouter"):
        prefix_node = _extract_kw(call, "prefix")
        if prefix_node is None:
            return _ReceiverBinding(module_name, var_name, FrameworkKind.FASTAPI, "router", "")
        prefix_val = _const_str(prefix_node)
        return _ReceiverBinding(
            module_name,
            var_name,
            FrameworkKind.FASTAPI,
            "router",
            prefix_val,
            is_dynamic_prefix=(prefix_val is None),
        )
    if _match_ctor_name(call, ctx.flask_app_ctors, ctx.flask_aliases, "Flask"):
        return _ReceiverBinding(module_name, var_name, FrameworkKind.FLASK, "app", "")
    if _match_ctor_name(call, ctx.flask_bp_ctors, ctx.flask_aliases, "Blueprint"):
        prefix_node = _extract_kw(call, "url_prefix")
        if prefix_node is None:
            return _ReceiverBinding(module_name, var_name, FrameworkKind.FLASK, "blueprint", "")
        prefix_val = _const_str(prefix_node)
        return _ReceiverBinding(
            module_name,
            var_name,
            FrameworkKind.FLASK,
            "blueprint",
            prefix_val,
            is_dynamic_prefix=(prefix_val is None),
        )
    return None


def _collect_single_hop_prefixes(
    contexts: Mapping[str, _ModuleFrameworkContext],
) -> dict[tuple[str, str], tuple[str | None, bool]]:
    """Map (target_module, router_var_name) -> (outer_prefix, is_dynamic) via single-hop include/register."""
    outer_prefixes: dict[tuple[str, str], tuple[str | None, bool]] = {}

    for ctx in contexts.values():
        for node in ctx.module.tree.body:
            if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
                continue
            call = node.value
            if not isinstance(call.func, ast.Attribute) or not isinstance(
                call.func.value, ast.Name
            ):
                continue
            app_name = call.func.value.id
            app_binding = ctx.receivers.get(app_name)
            if app_binding is None or app_binding.kind != "app":
                continue

            method = call.func.attr
            is_fastapi_include = (
                app_binding.framework is FrameworkKind.FASTAPI and method == "include_router"
            )
            is_flask_register = (
                app_binding.framework is FrameworkKind.FLASK and method == "register_blueprint"
            )
            if not (is_fastapi_include or is_flask_register):
                continue
            if not call.args or not isinstance(call.args[0], ast.Name):
                continue

            arg_name = call.args[0].id
            prefix_kw_name = "prefix" if is_fastapi_include else "url_prefix"
            prefix_node = _extract_kw(call, prefix_kw_name)
            if prefix_node is None:
                outer_prefix: str | None = ""
                is_dyn = False
            else:
                outer_prefix = _const_str(prefix_node)
                is_dyn = outer_prefix is None

            if arg_name in ctx.receivers:
                target_key = (ctx.module.module_name, arg_name)
                if target_key in outer_prefixes and outer_prefixes[target_key] != (outer_prefix, is_dyn):
                    outer_prefixes[target_key] = (None, True)
                else:
                    outer_prefixes[target_key] = (outer_prefix, is_dyn)
            elif arg_name in ctx.direct_imports:
                target_mod, orig_name = ctx.direct_imports[arg_name]
                target_ctx = contexts.get(target_mod)
                if target_ctx is not None and orig_name in target_ctx.receivers:
                    target_binding = target_ctx.receivers[orig_name]
                    if target_binding.framework is app_binding.framework:
                        target_key = (target_mod, orig_name)
                        if target_key in outer_prefixes and outer_prefixes[target_key] != (outer_prefix, is_dyn):
                            outer_prefixes[target_key] = (None, True)
                        else:
                            outer_prefixes[target_key] = (outer_prefix, is_dyn)

    return outer_prefixes


def _extract_methods_list(node: ast.AST | None) -> tuple[list[str], bool]:
    if node is None:
        return ["GET"], False
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        methods: list[str] = []
        for el in node.elts:
            val = _const_str(el)
            if val is None:
                return ["UNKNOWN"], True
            methods.append(val.upper())
        return (methods or ["UNKNOWN"]), False
    return ["UNKNOWN"], True


def _extract_request_schemas(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    known_schemas: set[str],
    limits: ScannerLimits,
) -> tuple[str, ...]:
    found: list[str] = []
    all_args = list(func.args.posonlyargs) + list(func.args.args) + list(func.args.kwonlyargs)
    for arg in all_args:
        if arg.annotation is None:
            continue
        ann = format_ast_expr(arg.annotation, max_chars=limits.max_format_chars)
        short = ann.split(".")[-1]
        if short in known_schemas and short not in found:
            found.append(short)
    return tuple(found)


def extract_framework_routes(
    extraction: ASTExtractionResult,
    limits: ScannerLimits | None = None,
) -> RouteExtractionResult:
    """Statically recognize FastAPI, Flask, and unconfirmed UNKNOWN routes."""
    active_limits = limits if limits is not None else ScannerLimits()
    if not isinstance(active_limits, ScannerLimits):
        raise ValueError("limits must be a ScannerLimits instance.")

    known_schemas = {sch.name for sch in extraction.schemas}
    contexts = {
        mod.module_name: _build_module_context(mod) for mod in extraction.parsed_modules
    }
    outer_prefixes = _collect_single_hop_prefixes(contexts)

    routes: list[RouteEvidence] = []
    issues: list[ScanIssue] = []

    for mod in extraction.parsed_modules:
        ctx = contexts[mod.module_name]
        lines = mod.source_text.splitlines(keepends=True)

        for node in mod.tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            handler_qual = f"{mod.module_name}.{node.name}"
            req_schemas = _extract_request_schemas(node, known_schemas, active_limits)

            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                    continue
                if not isinstance(dec.func.value, ast.Name):
                    continue

                receiver_name = dec.func.value.id
                attr_name = dec.func.attr
                if attr_name not in _ROUTE_LIKE_DECORATORS:
                    continue

                binding = ctx.receivers.get(receiver_name)
                path_node = (
                    dec.args[0]
                    if dec.args
                    else (_extract_kw(dec, "path") or _extract_kw(dec, "rule"))
                )
                raw_path = _const_str(path_node)

                if binding is None:
                    # Only treat unconfirmed decorators as UNKNOWN routes if they look like URL paths.
                    if raw_path is None or not raw_path.startswith("/"):
                        continue
                    methods = (
                        [attr_name.upper()]
                        if attr_name in _FASTAPI_METHOD_DECORATORS
                        else _extract_methods_list(_extract_kw(dec, "methods"))[0]
                    )
                    loc = make_code_location(
                        mod.file_record,
                        lines,
                        dec,
                        max_excerpt_chars=active_limits.max_excerpt_chars,
                    )
                    for m in methods:
                        routes.append(
                            RouteEvidence(
                                route_id=f"{handler_qual}:{dec.lineno}:{m}",
                                framework=FrameworkKind.UNKNOWN,
                                http_method=m,
                                path=raw_path,
                                handler_qualified_name=handler_qual,
                                location=loc,
                                request_schema_names=req_schemas,
                                origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
                            )
                        )
                    continue

                if binding.framework is FrameworkKind.FASTAPI:
                    allowed = _FASTAPI_METHOD_DECORATORS | {"api_route"}
                else:
                    allowed = _FLASK_METHOD_DECORATORS | {"route"}
                if attr_name not in allowed:
                    continue

                dynamic_methods = False
                if attr_name in _FASTAPI_METHOD_DECORATORS:
                    methods = [attr_name.upper()]
                else:
                    methods, dynamic_methods = _extract_methods_list(_extract_kw(dec, "methods"))

                outer_entry = outer_prefixes.get((mod.module_name, receiver_name))
                used_composed_prefix = False
                is_dynamic = raw_path is None or binding.is_dynamic_prefix

                if raw_path is None or binding.is_dynamic_prefix:
                    composed_path = "<dynamic>"
                else:
                    composed_path = raw_path
                    if binding.prefix:
                        composed_path = _join_url_paths(binding.prefix, composed_path)
                        used_composed_prefix = True
                    if outer_entry is not None:
                        outer_prefix, outer_dyn = outer_entry
                        if outer_dyn or outer_prefix is None:
                            is_dynamic = True
                            composed_path = "<dynamic>"
                        elif outer_prefix:
                            composed_path = _join_url_paths(outer_prefix, composed_path)
                            used_composed_prefix = True

                origin = (
                    EvidenceOrigin.INFERRED_RELATIONSHIP
                    if (used_composed_prefix or is_dynamic or dynamic_methods)
                    else EvidenceOrigin.OBSERVED_FACT
                )

                resp_model_node = _extract_kw(dec, "response_model")
                resp_schema = (
                    format_ast_expr(resp_model_node, max_chars=active_limits.max_format_chars)
                    if resp_model_node is not None
                    and binding.framework is FrameworkKind.FASTAPI
                    else None
                )
                status_val = _const_int(_extract_kw(dec, "status_code"))
                status_hint = (
                    status_val
                    if status_val is not None and 100 <= status_val <= 599
                    else None
                )

                loc = make_code_location(
                    mod.file_record,
                    lines,
                    dec,
                    max_excerpt_chars=active_limits.max_excerpt_chars,
                )
                for m in methods:
                    routes.append(
                        RouteEvidence(
                            route_id=f"{handler_qual}:{dec.lineno}:{m}",
                            framework=binding.framework,
                            http_method=m,
                            path=composed_path,
                            handler_qualified_name=handler_qual,
                            location=loc,
                            request_schema_names=req_schemas,
                            response_schema_name=resp_schema,
                            status_code_hint=status_hint,
                            origin=origin,
                        )
                    )

    return RouteExtractionResult(routes=tuple(routes), issues=tuple(issues))
