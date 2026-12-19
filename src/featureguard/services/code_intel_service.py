"""Advisory Static Code Intelligence application service (M9.4A)."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
from typing import Any

from featureguard.code_intel import (
    CallGraphLimits,
    CodeAnalysisResult,
    CodeScanError,
    DataFlowLimits,
    DeepCodeAnalysisResult,
    EvidenceMappingLimits,
    ExecutionPathLimits,
    IndexLimits,
    ScannerLimits,
    analyze_codebase_deep,
    analyze_codebase_with_traceability,
    render_deep_analysis_markdown,
)
from featureguard.explainer import sanitize_evidence_text
from featureguard.project import (
    ArtifactCategory,
    ArtifactInfo,
    FEATUREGUARD_COMPAT_VERSION,
    ProjectError,
    ProjectNotFoundError,
    artifact_exists,
    list_artifacts,
    load_artifact,
    open_project,
    save_artifact,
    write_atomic_json_value,
    write_atomic_text_file,
)
from featureguard.services.errors import (
    ServiceExecutionError,
    ServiceNotFoundError,
    ServiceValidationError,
)
from featureguard.services.models import (
    CodeIntelServiceResult,
    DOMAIN_SERIALIZATION_VERSION,
)
from featureguard.services.requirement_service import RequirementReviewService
from featureguard.services.serialization import (
    deserialize_code_analysis,
    serialize_code_analysis,
)


class CodeIntelService:
    """Service-layer wrapper around M5 static Code Intelligence (strictly advisory)."""

    def __init__(
        self,
        requirement_service: RequirementReviewService | None = None,
    ) -> None:
        self._req_service = requirement_service or RequirementReviewService()

    def analyze_source(
        self,
        source_root: str | Path,
        *,
        project_root: str | Path | None = None,
        spec_name: str | None = None,
        limits: ScannerLimits | None = None,
        max_files: int | None = None,
        save_as: str | None = None,
        overwrite: bool = False,
    ) -> CodeIntelServiceResult:
        """Statically scan ``source_root`` and optionally compute advisory traceability."""
        if not str(source_root).strip():
            raise ServiceValidationError("Source directory path cannot be empty.")

        active_limits = limits
        if max_files is not None:
            if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files <= 0:
                raise ServiceValidationError("limit/max_files must be a positive integer.")
            base = limits if limits is not None else ScannerLimits()
            active_limits = ScannerLimits(
                max_files=max_files,
                max_file_bytes=base.max_file_bytes,
                max_total_bytes=base.max_total_bytes,
                max_depth=base.max_depth,
                max_ast_nodes=base.max_ast_nodes,
                max_ast_depth=base.max_ast_depth,
                max_format_chars=base.max_format_chars,
                max_excerpt_chars=base.max_excerpt_chars,
                ignored_dirs=base.ignored_dirs,
            )

        handle = None
        spec = None
        if spec_name is not None or save_as is not None:
            if project_root is None:
                raise ServiceValidationError(
                    "A FeatureGuard project workspace is required when spec_name or save_as is provided."
                )
            try:
                handle = open_project(project_root)
            except ProjectNotFoundError as exc:
                raise ServiceNotFoundError(str(exc)) from exc
            except ProjectError as exc:
                raise ServiceValidationError(str(exc)) from exc

            if spec_name is not None:
                spec = self._req_service.load_spec(handle.root_path, spec_name)

        try:
            analysis = analyze_codebase_with_traceability(
                source_root,
                spec=spec,
                limits=active_limits,
            )
        except CodeScanError as exc:
            raise ServiceValidationError(str(exc)) from exc
        except PermissionError as exc:
            raise ServiceExecutionError(
                "Permission denied while scanning source directory."
            ) from exc
        except OSError as exc:
            raise ServiceExecutionError(
                f"Filesystem error while scanning source directory ({type(exc).__name__})."
            ) from exc

        linked_ids = {link.requirement_id for link in analysis.traceability_links}
        unmapped = (
            tuple(
                req.requirement_id
                for req in spec.requirements
                if req.requirement_id not in linked_ids
            )
            if spec is not None
            else ()
        )

        now = datetime.now(timezone.utc)
        id_seed = f"{analysis.evidence.root_label}|{spec.spec_id if spec else ''}|{now.isoformat()}"
        analysis_id = f"CI-{hashlib.sha256(id_seed.encode('utf-8')).hexdigest()[:12]}"

        service_res = CodeIntelServiceResult(
            analysis_id=analysis_id,
            source_root_label=analysis.evidence.root_label,
            analyzed_at=now,
            result=analysis,
            spec_name=spec_name,
            spec_id=spec.spec_id if spec is not None else None,
            unmapped_requirement_ids=unmapped,
            saved_artifact_name=save_as,
            from_cache=False,
            schema_version=DOMAIN_SERIALIZATION_VERSION,
        )

        if save_as is not None:
            assert handle is not None
            try:
                save_artifact(
                    handle.root_path,
                    ArtifactCategory.ARTIFACTS,
                    save_as,
                    serialize_code_analysis(service_res),
                    schema_version=DOMAIN_SERIALIZATION_VERSION,
                    overwrite=overwrite,
                )
            except ProjectError as exc:
                raise ServiceValidationError(str(exc)) from exc

        return service_res

    def load_analysis(
        self,
        project_root: str | Path,
        analysis_name: str,
    ) -> CodeIntelServiceResult:
        """Load and strictly validate a persisted CodeIntelServiceResult."""
        try:
            handle = open_project(project_root)
            if not artifact_exists(handle.root_path, ArtifactCategory.ARTIFACTS, analysis_name):
                raise ServiceNotFoundError(
                    f"Code analysis {analysis_name!r} not found in project."
                )
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.ARTIFACTS,
                analysis_name,
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return deserialize_code_analysis(payload)

    def list_analyses(self, project_root: str | Path) -> list[ArtifactInfo]:
        """List persisted artifact records under the project's artifacts directory."""
        try:
            handle = open_project(project_root)
            return list_artifacts(handle.root_path, ArtifactCategory.ARTIFACTS)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    @staticmethod
    def find_evidence(analysis: CodeAnalysisResult, target_id: str) -> dict[str, Any]:
        """Look up bounded static evidence for a route_id, symbol_id, or schema_id."""
        if not isinstance(target_id, str) or not target_id.strip():
            raise ServiceValidationError("target_id must be a non-empty identifier.")
        tid = target_id.strip()

        for route in analysis.evidence.routes:
            if route.route_id == tid:
                return {
                    "advisory": True,
                    "target_kind": "route",
                    "target_id": route.route_id,
                    "framework": route.framework.value,
                    "http_method": route.http_method,
                    "path": route.path,
                    "handler_qualified_name": route.handler_qualified_name,
                    "request_schema_names": list(route.request_schema_names),
                    "response_schema_name": route.response_schema_name,
                    "status_code_hint": route.status_code_hint,
                    "origin": route.origin.value,
                    "location": {
                        "relative_path": route.location.relative_path,
                        "line_start": route.location.line_start,
                        "line_end": route.location.line_end,
                        "file_sha256": route.location.file_sha256,
                        "excerpt": route.location.excerpt,
                    },
                }

        for sym in analysis.evidence.symbols:
            if sym.symbol_id == tid:
                return {
                    "advisory": True,
                    "target_kind": "symbol",
                    "target_id": sym.symbol_id,
                    "kind": sym.kind.value,
                    "module_name": sym.module_name,
                    "qualified_name": sym.qualified_name,
                    "signature": sym.signature,
                    "decorators": list(sym.decorators),
                    "origin": sym.origin.value,
                    "location": {
                        "relative_path": sym.location.relative_path,
                        "line_start": sym.location.line_start,
                        "line_end": sym.location.line_end,
                        "file_sha256": sym.location.file_sha256,
                        "excerpt": sym.location.excerpt,
                    },
                }

        for schema in analysis.evidence.schemas:
            if schema.schema_id == tid:
                return {
                    "advisory": True,
                    "target_kind": "schema",
                    "target_id": schema.schema_id,
                    "name": schema.name,
                    "base_classes": list(schema.base_classes),
                    "fields": [
                        {
                            "name": fld.name,
                            "type_annotation": fld.type_annotation,
                            "requiredness": fld.requiredness.value,
                        }
                        for fld in schema.fields
                    ],
                    "origin": schema.origin.value,
                    "location": {
                        "relative_path": schema.location.relative_path,
                        "line_start": schema.location.line_start,
                        "line_end": schema.location.line_end,
                        "file_sha256": schema.location.file_sha256,
                        "excerpt": schema.location.excerpt,
                    },
                }

        raise ServiceNotFoundError(f"Code evidence {tid!r} not found in analysis.")

    def summarize_traceability(
        self,
        service_result: CodeIntelServiceResult,
        *,
        project_root: str | Path | None = None,
    ) -> dict[str, Any]:
        """Return an advisory-only summary of requirement-to-code traceability."""
        req_titles: dict[str, str] = {}
        if project_root is not None and service_result.spec_name is not None:
            try:
                spec = self._req_service.load_spec(project_root, service_result.spec_name)
                req_titles = {r.requirement_id: r.title for r in spec.requirements}
            except (ServiceNotFoundError, ServiceValidationError):
                req_titles = {}

        route_locs = {
            r.route_id: f"{r.location.relative_path}:{r.location.line_start}-{r.location.line_end}"
            for r in service_result.result.evidence.routes
        }
        sym_locs = {
            s.symbol_id: f"{s.location.relative_path}:{s.location.line_start}-{s.location.line_end}"
            for s in service_result.result.evidence.symbols
        }

        return {
            "advisory": True,
            "authoritative_for_verdicts": False,
            "analysis_id": service_result.analysis_id,
            "from_cache": service_result.from_cache,
            "spec_name": service_result.spec_name,
            "spec_id": service_result.spec_id,
            "links": [
                {
                    "requirement_id": link.requirement_id,
                    "requirement_title": req_titles.get(link.requirement_id),
                    "target_kind": link.target_kind,
                    "target_id": link.target_id,
                    "location": (
                        route_locs.get(link.target_id)
                        if link.target_kind == "route"
                        else sym_locs.get(link.target_id)
                    ),
                    "match_strength": link.match_strength.value,
                    "match_reasons": list(link.match_reasons),
                    "origin": link.origin.value,
                }
                for link in service_result.result.traceability_links
            ],
            "unmapped_requirement_ids": list(service_result.unmapped_requirement_ids),
            "unmapped_requirements": [
                {"requirement_id": rid, "title": req_titles.get(rid)}
                for rid in service_result.unmapped_requirement_ids
            ],
            "note": (
                "Static traceability links are advisory navigation hints only; "
                "unmapped requirements do not imply missing runtime implementation."
            ),
        }

    @staticmethod
    def _safe_md(text: str, max_chars: int = 300) -> str:
        sanitized, _ = sanitize_evidence_text(text, max_chars=max_chars)
        return "".join(ch for ch in sanitized if ch in ("\n", "\t") or ord(ch) >= 32).replace("`", "'")

    def render_analysis_markdown(
        self,
        service_result: CodeIntelServiceResult,
        *,
        project_root: str | Path | None = None,
    ) -> str:
        """Render a sanitized, strictly advisory Markdown report for a CodeIntelServiceResult."""
        ev = service_result.result.evidence
        trace = self.summarize_traceability(service_result, project_root=project_root)
        lines: list[str] = [
            f"# FeatureGuard Advisory Code Intelligence Report: `{self._safe_md(service_result.analysis_id, 64)}`",
            "",
            "> **ADVISORY ONLY (M5):** Static AST/route/traceability evidence does not execute candidate code, "
            "approve models or ActionBindings, or establish M4 runtime verdicts.",
            "",
            f"- **FeatureGuard Version**: `{FEATUREGUARD_COMPAT_VERSION}`",
            f"- **Analysis ID**: `{self._safe_md(service_result.analysis_id, 64)}`",
            f"- **Source Label**: `{self._safe_md(service_result.source_root_label, 120)}`",
            f"- **Analyzed At**: `{service_result.analyzed_at.isoformat()}`",
            f"- **From Saved Analysis**: `{service_result.from_cache}`",
            f"- **Specification**: `{self._safe_md(service_result.spec_name or 'N/A', 64)}` (`{self._safe_md(service_result.spec_id or 'N/A', 64)}`)",
            "",
            "## Scanner Summary & Limitations",
            f"- **Files Scanned**: `{len(ev.files)}`",
            f"- **Routes**: `{len(ev.routes)}`",
            f"- **Symbols**: `{len(ev.symbols)}`",
            f"- **Schemas**: `{len(ev.schemas)}`",
            f"- **Import Dependencies**: `{len(ev.dependencies)}`",
            f"- **Scan Issues**: `{len(ev.issues)}`",
            f"- **Truncated by Limits**: `{ev.truncated}`",
            f"- **Snapshot Consistent**: `{ev.snapshot_consistent}`",
        ]
        if ev.issues:
            lines.extend(["", "### Scan Issues"])
            for iss in ev.issues[:50]:
                lines.append(
                    f"- [{iss.severity.value}] `{self._safe_md(iss.relative_path, 120)}` "
                    f"`{self._safe_md(iss.code, 48)}`: {self._safe_md(iss.message, 200)}"
                )
        lines.extend(["", "## Discovered Routes"])
        if not ev.routes:
            lines.append("No routes discovered.")
        else:
            for r in ev.routes:
                lines.append(
                    f"- `{r.route_id}` (`{r.framework.value}`): `{r.http_method} {self._safe_md(r.path, 120)}` "
                    f"-> `{self._safe_md(r.handler_qualified_name, 120)}` "
                    f"(`{self._safe_md(r.location.relative_path, 120)}:{r.location.line_start}`)"
                )
        lines.extend(["", "## Discovered Schemas & Symbols"])
        lines.append(f"- **Schemas ({len(ev.schemas)})**: " + (", ".join(f"`{self._safe_md(s.name, 64)}`" for s in ev.schemas[:30]) or "None"))
        lines.append(f"- **Symbols ({len(ev.symbols)})**: " + (", ".join(f"`{self._safe_md(sym.qualified_name, 64)}`" for sym in ev.symbols[:30]) or "None"))

        lines.extend(["", "## Advisory Requirement-to-Code Traceability"])
        if service_result.spec_id is None:
            lines.append("No requirement specification associated with this analysis.")
        else:
            links = trace["links"]
            if not links:
                lines.append("No static traceability links suggested.")
            else:
                for link in links:
                    title = f" ({self._safe_md(str(link['requirement_title']), 80)})" if link.get("requirement_title") else ""
                    loc = f" at `{self._safe_md(str(link['location']), 120)}`" if link.get("location") else ""
                    lines.append(
                        f"- `{self._safe_md(str(link['requirement_id']), 32)}`{title} -> "
                        f"`{link['target_kind']}:{self._safe_md(str(link['target_id']), 64)}`{loc} "
                        f"[strength=`{link['match_strength']}`, origin=`{link['origin']}`]"
                    )
            lines.extend(["", "### Unmapped Requirements (Advisory)"])
            unmapped = trace["unmapped_requirements"]
            if not unmapped:
                lines.append("All requirements in the specification had at least one advisory static link.")
            else:
                for item in unmapped:
                    title = f": {self._safe_md(str(item['title']), 120)}" if item.get("title") else ""
                    lines.append(f"- `{self._safe_md(str(item['requirement_id']), 32)}`{title}")
                lines.append(f"\n> {trace['note']}")

        return "\n".join(lines) + "\n"

    @staticmethod
    def _prepare_export_target(output_path: str | Path) -> Path:
        if not str(output_path).strip():
            raise ServiceValidationError("Export output path cannot be empty.")
        raw = Path(output_path)
        if ".." in raw.parts:
            raise ServiceValidationError("Export output path must not contain '..' traversal segments.")
        try:
            raw.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ServiceValidationError(f"Failed preparing export directory: {type(exc).__name__}.") from exc
        return raw

    def export_analysis_json(
        self,
        project_root: str | Path,
        analysis_name: str,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """Export a persisted analysis as a sanitized, advisory JSON report (never rescanning)."""
        target = self._prepare_export_target(output_path)
        service_res = self.load_analysis(project_root, analysis_name)
        payload = {
            "featureguard_version": FEATUREGUARD_COMPAT_VERSION,
            "schema_version": DOMAIN_SERIALIZATION_VERSION,
            "advisory": True,
            "authoritative_for_verdicts": False,
            "analysis": serialize_code_analysis(service_res),
            "traceability_summary": self.summarize_traceability(service_res, project_root=project_root),
        }
        try:
            write_atomic_json_value(target, payload, overwrite=overwrite)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return target

    def export_analysis_markdown(
        self,
        project_root: str | Path,
        analysis_name: str,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> tuple[Path, str]:
        """Export a persisted analysis as a sanitized, advisory Markdown report (never rescanning)."""
        target = self._prepare_export_target(output_path)
        service_res = self.load_analysis(project_root, analysis_name)
        markdown = self.render_analysis_markdown(service_res, project_root=project_root)
        try:
            write_atomic_text_file(target, markdown, overwrite=overwrite, suffix=".md")
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return target, markdown

    def analyze_source_deep(
        self,
        source_root: str | Path,
        *,
        project_root: str | Path | None = None,
        spec_name: str | None = None,
        save_as: str | None = None,
        overwrite: bool = False,
        limits: ScannerLimits | None = None,
        index_limits: IndexLimits | None = None,
        graph_limits: CallGraphLimits | None = None,
        flow_limits: DataFlowLimits | None = None,
        path_limits: ExecutionPathLimits | None = None,
        mapping_limits: EvidenceMappingLimits | None = None,
    ) -> DeepCodeAnalysisResult:
        """Run M10.2–M10.6 deep static analysis (strictly advisory)."""
        if not str(source_root).strip():
            raise ServiceValidationError("source_root cannot be empty.")
        spec = None
        if spec_name is not None:
            if project_root is None:
                raise ServiceValidationError("project_root is required when spec_name is provided.")
            spec = self._req_service.load_spec(project_root, spec_name)

        try:
            result = analyze_codebase_deep(
                source_root,
                spec=spec,
                limits=limits,
                index_limits=index_limits,
                graph_limits=graph_limits,
                flow_limits=flow_limits,
                path_limits=path_limits,
                mapping_limits=mapping_limits,
            )
        except CodeScanError as exc:
            raise ServiceValidationError(str(exc)) from exc
        except ValueError as exc:
            raise ServiceValidationError(str(exc)) from exc
        except Exception as exc:
            raise ServiceExecutionError(f"Deep code analysis failed: {exc}") from exc

        if save_as is not None:
            if project_root is None:
                raise ServiceValidationError("project_root is required when save_as is provided.")
            try:
                handle = open_project(project_root)
                if artifact_exists(handle.root_path, ArtifactCategory.ARTIFACTS, save_as) and not overwrite:
                    raise ServiceValidationError(
                        f"Artifact '{save_as}' already exists. Pass overwrite=True to replace."
                    )
                save_artifact(
                    handle.root_path,
                    ArtifactCategory.ARTIFACTS,
                    save_as,
                    result.to_dict(),
                    schema_version=DOMAIN_SERIALIZATION_VERSION,
                )
            except ProjectNotFoundError as exc:
                raise ServiceNotFoundError(str(exc)) from exc
            except ProjectError as exc:
                raise ServiceValidationError(str(exc)) from exc

        return result

    def export_deep_analysis_json(
        self,
        result: DeepCodeAnalysisResult,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """Export a deep analysis result as a versioned, advisory JSON report."""
        target = self._prepare_export_target(output_path)
        payload = {
            "featureguard_version": FEATUREGUARD_COMPAT_VERSION,
            "schema_version": DOMAIN_SERIALIZATION_VERSION,
            "advisory": True,
            "authoritative_for_verdicts": False,
            "deep_analysis": result.to_dict(),
        }
        try:
            write_atomic_json_value(target, payload, overwrite=overwrite)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return target

    def export_deep_analysis_markdown(
        self,
        result: DeepCodeAnalysisResult,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> tuple[Path, str]:
        """Export a deep analysis result as an advisory Markdown report."""
        target = self._prepare_export_target(output_path)
        markdown = render_deep_analysis_markdown(result)
        try:
            write_atomic_text_file(target, markdown, overwrite=overwrite, suffix=".md")
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return target, markdown
