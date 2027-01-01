"""FastAPI backend for the SpecTrace local dashboard (ESC-1.3 / ESC-1.3B).

Serves HTML/CSS/vanilla-JS assets and JSON endpoints strictly wrapping
existing ProjectService, RequirementReviewService, VerificationService, and
CodeIntelService (M5/M10 advisory static analysis).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
import secrets
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
import httpx
import logging
from pydantic import BaseModel, Field

from featureguard.dashboard.m10_nav import (
    MAX_CONTEXT_LINES,
    MAX_PAGE_LIMIT,
    DeepAnalysisSnapshotStore,
    read_safe_source_excerpt,
)
from featureguard.llm import LLMConfig, OllamaProvider
from featureguard.project import ArtifactCategory
from featureguard.services import (
    CandidateService,
    CodeIntelService,
    ProjectService,
    ReportService,
    RequirementReviewService,
    ServiceApprovalError,
    ServiceError,
    ServiceExecutionError,
    ServiceNotFoundError,
    StatelessChecksService,
    VerificationService,
)

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_ALLOWED_STATIC = {
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}
_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_CSRF_HEADER = "x-spectrace-csrf"
_PACKAGE_VERSION = "0.2.0rc1"


class ProjectPathPayload(BaseModel):
    path: str = Field(..., min_length=1, max_length=1024)


class ProjectCreatePayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    path: str = Field(..., min_length=1, max_length=1024)
    description: str = Field(default="", max_length=500)


class CodeIntelRequestPayload(BaseModel):
    source_id: str = Field(..., min_length=1, max_length=120)
    spec_name: str | None = Field(default=None, max_length=120)


class VerificationRunPayload(BaseModel):
    model_config = {"extra": "forbid"}

    spec_name: str = Field(..., min_length=1, max_length=120)
    candidate_name: str = Field(default="candidate_model", min_length=1, max_length=120)
    approval_name: str = Field(default="approval", min_length=1, max_length=120)
    bindings_name: str | None = Field(default="bindings", max_length=120)
    candidate_config_name: str | None = Field(default=None, max_length=120)
    run_name: str | None = Field(default=None, max_length=120)
    setup_authorized: bool = False
    explicit_confirm: bool = False


class CoverageAnalyzePayload(BaseModel):
    model_config = {"extra": "forbid"}

    spec_name: str = Field(..., min_length=1, max_length=120)
    run_name: str = Field(..., min_length=1, max_length=120)
    source_id: str | None = Field(default=None, max_length=120)
    include_plan: bool = False


class ReportGeneratePayload(BaseModel):
    model_config = {"extra": "forbid"}

    run_name: str = Field(..., min_length=1, max_length=120)
    format: Literal["json", "markdown"]
    overwrite: bool = True


class WizardAnalyzePayload(BaseModel):
    model_config = {"extra": "forbid"}

    rules_text: str = Field(..., min_length=1, max_length=32000)
    model: str | None = Field(default=None, max_length=120)


class WizardClarifyItemPayload(BaseModel):
    model_config = {"extra": "forbid"}

    clarification_id: str = Field(default="", max_length=120)
    requirement_id: str = Field(..., min_length=1, max_length=120)
    question: str = Field(..., min_length=1, max_length=2000)
    answer: str = Field(default="", max_length=4000)
    target_field: Literal["", "actor", "preconditions", "action", "expected_outcomes", "constraints"] = ""
    target_claim_index: int | None = None
    resolved: bool = False


class WizardClarifyPayload(BaseModel):
    model_config = {"extra": "forbid"}

    answers: list[WizardClarifyItemPayload] = Field(..., min_length=1, max_length=200)


_WIZARD_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
_WIZARD_OLLAMA_TIMEOUT_S = 300.0
_WIZARD_PREFERRED_MODEL = "qwen2.5-coder:7b"
_WIZARD_NO_RULES_MSG = (
    "I couldn't find a rule in that. Write what the app should do, "
    "for example: A visitor who is not logged in cannot open /warden."
)
_WIZARD_UNEXPECTED_MSG = "Something unexpected went wrong. Please try again."
_logger = logging.getLogger(__name__)


_SAFE_DOWNLOAD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _validate_safe_artifact_name(name: str, field_name: str) -> str:
    clean = name.strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {field_name}. Path separators and traversal sequences are not allowed.",
        )
    return clean


@dataclass
class _DashboardState:
    active_project: Path | None = None


def _host_is_allowed(host_header: str) -> bool:
    if not host_header:
        return True
    raw = host_header.strip().lower()
    if raw.startswith("["):
        host = raw.split("]", 1)[0].lstrip("[")
    else:
        host = raw.split(":", 1)[0]
    return host in _LOOPBACK_HOSTS


def _origin_is_allowed(origin_header: str) -> bool:
    if not origin_header:
        return True
    parsed = urlparse(origin_header.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    return parsed.hostname.lower() in _LOOPBACK_HOSTS


def create_dashboard_app(
    *,
    default_project_root: str | Path | None = None,
    allowed_source_roots: Mapping[str, str | Path] | None = None,
    project_service: ProjectService | None = None,
    requirement_service: RequirementReviewService | None = None,
    verification_service: VerificationService | None = None,
    code_intel_service: CodeIntelService | None = None,
    candidate_service: CandidateService | None = None,
    coverage_service: Any | None = None,
    report_service: ReportService | None = None,
) -> FastAPI:
    """Create the local-only SpecTrace FastAPI dashboard application."""
    from featureguard.services.coverage_service import CoverageService

    proj_svc = project_service or ProjectService()
    req_svc = requirement_service or RequirementReviewService()
    ver_svc = verification_service or VerificationService()
    code_svc = code_intel_service or CodeIntelService(req_svc)
    cand_svc = candidate_service or CandidateService()
    cov_svc = coverage_service or CoverageService(
        requirement_service=req_svc,
        verification_service=ver_svc,
    )
    rep_svc = report_service or ReportService(verification_service=ver_svc)
    checks_svc = StatelessChecksService()
    state = _DashboardState()
    csrf_token = secrets.token_urlsafe(32)
    snapshot_store = DeepAnalysisSnapshotStore()

    registered_sources: dict[str, tuple[str, Path]] = {}
    for src_id, raw_path in (allowed_source_roots or {}).items():
        clean_id = str(src_id).strip()
        if not clean_id or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
            raise ValueError(f"Invalid source_id: {src_id!r}")
        resolved = Path(raw_path).resolve()
        registered_sources[clean_id] = (resolved.name, resolved)

    if default_project_root is not None:
        handle = proj_svc.open_project(default_project_root)
        state.active_project = handle.root_path

    app = FastAPI(
        title="SpecTrace Local Dashboard",
        version=_PACKAGE_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def _local_security_middleware(request: Request, call_next: Any) -> Response:
        if not _host_is_allowed(request.headers.get("host", "")):
            return JSONResponse(
                status_code=403,
                content={"error": "Dashboard only accepts local loopback Host headers."},
            )
        if not _origin_is_allowed(request.headers.get("origin", "")):
            return JSONResponse(
                status_code=403,
                content={"error": "Cross-origin requests from non-loopback origins are blocked."},
            )
        if (
            request.url.path.startswith("/api/")
            and request.method.upper() in _STATE_CHANGING_METHODS
        ):
            provided = request.headers.get(_CSRF_HEADER, "")
            if not provided or not secrets.compare_digest(provided, csrf_token):
                return JSONResponse(
                    status_code=403,
                    content={"error": "Missing or invalid CSRF token."},
                )

        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def _require_project() -> Path:
        if state.active_project is None:
            raise HTTPException(
                status_code=400,
                detail="No project selected. Open or create a project workspace first.",
            )
        return state.active_project

    def _resolve_source_id(source_id: str) -> tuple[str, Path]:
        clean = source_id.strip()
        entry = registered_sources.get(clean)
        if entry is None:
            raise HTTPException(
                status_code=404,
                detail="Unknown source_id. Only server-registered source directories may be analyzed.",
            )
        return entry

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html_path = _STATIC_DIR / "index.html"
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))

    @app.get("/static/{filename}")
    def static_asset(filename: str) -> FileResponse:
        media_type = _ALLOWED_STATIC.get(filename)
        if media_type is None:
            raise HTTPException(status_code=404, detail="Static asset not found.")
        asset_path = _STATIC_DIR / filename
        if not asset_path.is_file():
            raise HTTPException(status_code=404, detail="Static asset not found.")
        return FileResponse(asset_path, media_type=media_type)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "product": "SpecTrace",
            "package": "featureguard",
            "version": _PACKAGE_VERSION,
            "mode": "local_loopback_only",
            "csrf_token": csrf_token,
            "active_project": str(state.active_project) if state.active_project else None,
        }

    @app.post("/api/projects/open")
    def open_project_endpoint(payload: ProjectPathPayload) -> dict[str, Any]:
        try:
            handle = proj_svc.open_project(payload.path.strip())
            info = proj_svc.get_project_info(handle)
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state.active_project = handle.root_path
        return _serialize_project_info(info, handle.root_path)

    @app.post("/api/projects/create")
    def create_project_endpoint(payload: ProjectCreatePayload) -> dict[str, Any]:
        clean_name = payload.name.strip()
        if not clean_name:
            raise HTTPException(status_code=400, detail="Project name cannot be empty.")
        try:
            handle = proj_svc.create_project(payload.path.strip(), clean_name)
            info = proj_svc.get_project_info(handle)
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state.active_project = handle.root_path
        return _serialize_project_info(info, handle.root_path)

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        if state.active_project is None:
            return {
                "project_selected": False,
                "project": None,
                "recent_runs": [],
                "counts": {},
                "verdict_authority": "M4 Independent Verification Oracle",
            }
        root = state.active_project
        try:
            handle = proj_svc.open_project(root)
            info = proj_svc.get_project_info(handle)
            run_artifacts = ver_svc.list_runs(root)
            spec_artifacts = [
                a for a in req_svc.list_specs(root) if not a.name.endswith("_source")
            ]
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        recent_runs: list[dict[str, Any]] = []
        for art in run_artifacts:
            try:
                rec = ver_svc.load_run(root, art.name)
                is_finished = rec.verification_report is not None
                verdict = (
                    rec.verification_report.overall_verdict.value
                    if is_finished
                    else "unfinished"
                )
                req_counts: dict[str, int] = {}
                if rec.verification_report is not None:
                    for rv in rec.verification_report.requirement_results:
                        key = rv.implementation_status.value
                        req_counts[key] = req_counts.get(key, 0) + 1
                recent_runs.append(
                    {
                        "run_id": art.name,
                        "workflow_id": rec.workflow_id,
                        "spec_id": rec.spec_id,
                        "status": rec.status.value,
                        "is_finished": is_finished,
                        "overall_verdict": verdict,
                        **_summarize_run_verdicts(rec),
                        "has_assertion_meta": rec.assertion_meta_ref is not None,
                        "requirement_status_counts": req_counts,
                        "recorded_at": rec.recorded_at.isoformat() if hasattr(rec, "recorded_at") and rec.recorded_at else None,
                    }
                )
            except ServiceError:
                recent_runs.append(
                    {
                        "run_id": art.name,
                        "status": "invalid",
                        "is_finished": False,
                        "overall_verdict": "invalid",
                        "error": "Persisted run record failed validation.",
                    }
                )
        recent_runs.sort(
            key=lambda item: (item.get("recorded_at") or "", item.get("run_id") or ""),
            reverse=True,
        )
        recent_runs = recent_runs[:20]

        return {
            "project_selected": True,
            "project": _serialize_project_info(info, root),
            "counts": {
                "specs": len(spec_artifacts),
                "runs": len(run_artifacts),
            },
            "recent_runs": recent_runs,
            "verdict_authority": "M4 Independent Verification Oracle",
        }

    @app.get("/api/requirements")
    def list_requirements() -> dict[str, Any]:
        root = _require_project()
        try:
            artifacts = [
                a for a in req_svc.list_specs(root) if not a.name.endswith("_source")
            ]
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "project_root": str(root),
            "specs": [
                {
                    "name": a.name,
                    "size_bytes": a.size_bytes,
                }
                for a in artifacts
            ],
        }

    @app.get("/api/requirements/{spec_name}")
    def get_requirement_spec(spec_name: str) -> dict[str, Any]:
        root = _require_project()
        try:
            spec = req_svc.load_spec(root, spec_name)
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "spec_name": spec_name,
            "spec_id": spec.spec_id,
            "original_text_sha256": spec.original_text_sha256,
            "normalized_text_sha256": spec.normalized_text_sha256,
            "requirement_count": len(spec.requirements),
            "requirements": [
                {
                    "requirement_id": r.requirement_id,
                    "title": r.title,
                    "status": r.status.value,
                    "actor": (
                        {"text": r.actor.text, "provenance": r.actor.provenance.value}
                        if r.actor is not None
                        else None
                    ),
                    "action": {
                        "text": r.action.text,
                        "provenance": r.action.provenance.value,
                    },
                    "expected_outcomes": [
                        {"text": o.text, "provenance": o.provenance.value}
                        for o in r.expected_outcomes
                    ],
                    "ambiguities": [
                        {
                            "code": a.code,
                            "message": a.message,
                            "question_for_user": a.question_for_user,
                        }
                        for a in r.ambiguities
                    ],
                }
                for r in spec.requirements
            ],
        }

    @app.get("/api/code-intel/sources")
    def list_code_intel_sources() -> dict[str, Any]:
        return {
            "sources": [
                {"source_id": sid, "label": label}
                for sid, (label, _path) in sorted(registered_sources.items())
            ]
        }

    @app.post("/api/code-intel/inspect")
    def code_intel_inspect(payload: CodeIntelRequestPayload) -> dict[str, Any]:
        label, src_path = _resolve_source_id(payload.source_id)
        spec_name = payload.spec_name.strip() if payload.spec_name else None
        if spec_name and state.active_project is None:
            raise HTTPException(
                status_code=400,
                detail="Select a project workspace before linking a specification.",
            )
        try:
            res = code_svc.analyze_source(
                src_path,
                project_root=state.active_project if spec_name else None,
                spec_name=spec_name,
            )
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        ev = res.result.evidence
        return {
            "mode": "m5_static_inspection",
            "advisory": True,
            "authoritative_for_verdicts": False,
            "source_id": payload.source_id.strip(),
            "source_label": label,
            "analysis_id": res.analysis_id,
            "spec_id": res.spec_id,
            "counts": {
                "files": len(ev.files),
                "routes": len(ev.routes),
                "symbols": len(ev.symbols),
                "schemas": len(ev.schemas),
                "dependencies": len(ev.dependencies),
                "traceability_links": len(res.result.traceability_links),
            },
            "truncated": bool(ev.truncated),
            "snapshot_consistent": bool(ev.snapshot_consistent),
            "files": [f.relative_path for f in ev.files[:50]],
            "routes": [
                {
                    "route_id": r.route_id,
                    "http_method": r.http_method,
                    "path": r.path,
                    "framework": r.framework.value,
                    "handler_qualified_name": r.handler_qualified_name,
                    "relative_path": r.location.relative_path,
                    "line_start": r.location.line_start,
                    "request_schema_names": list(r.request_schema_names),
                    "response_schema_name": r.response_schema_name,
                    "status_code_hint": r.status_code_hint,
                    "origin": r.origin.value,
                }
                for r in ev.routes[:50]
            ],
            "symbols": [
                {
                    "name": s.name,
                    "kind": s.kind.value if hasattr(s.kind, "value") else str(s.kind),
                    "relative_path": s.location.relative_path,
                }
                for s in ev.symbols[:60]
            ],
            "schemas": [
                {
                    "name": sc.name,
                    "relative_path": sc.location.relative_path,
                    "field_count": len(sc.fields),
                }
                for sc in ev.schemas[:50]
            ],
            "dependencies": sorted(
                {f"{d.source_module} -> {d.target_module}" for d in ev.dependencies}
            )[:50],
            "issues": [
                {
                    "code": iss.code,
                    "severity": iss.severity.value if hasattr(iss.severity, "value") else str(iss.severity),
                    "relative_path": iss.relative_path,
                    "message": iss.message,
                }
                for iss in ev.issues[:50]
            ],
            "unmapped_requirement_ids": list(res.unmapped_requirement_ids),
            "limitations": [
                "Advisory static AST/route analysis only: never executes candidate code.",
                "Never establishes runtime behaviour or M4 verification verdicts.",
            ],
        }

    @app.post("/api/code-intel/deep")
    def code_intel_deep(payload: CodeIntelRequestPayload) -> dict[str, Any]:
        label, src_path = _resolve_source_id(payload.source_id)
        spec_name = payload.spec_name.strip() if payload.spec_name else None
        if spec_name and state.active_project is None:
            raise HTTPException(
                status_code=400,
                detail="Select a project workspace before linking a specification.",
            )
        try:
            res = code_svc.analyze_source_deep(
                src_path,
                project_root=state.active_project if spec_name else None,
                spec_name=spec_name,
            )
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        idx = res.codebase_index
        cg = res.call_graph
        df = res.data_flow
        ep = res.exec_paths
        em = res.evidence_mapping
        snapshot = snapshot_store.create(
            source_id=payload.source_id.strip(),
            source_root=src_path,
            result=res,
        )
        return {
            "mode": "m10_deep_analysis",
            "snapshot_id": snapshot.snapshot_id,
            "advisory": True,
            "authoritative_for_verdicts": False,
            "source_id": payload.source_id.strip(),
            "source_label": label,
            "pipeline_fingerprint": res.pipeline_sha256,
            "complete": bool(res.is_complete),
            "truncated": bool(res.truncated),
            "counts": {
                "modules": len(idx.modules),
                "symbols": len(idx.symbols),
                "routes": len(idx.routes),
                "call_graph_edges": len(cg.edges),
                "data_flow_nodes": len(df.nodes),
                "data_flow_edges": len(df.edges),
                "execution_path_summaries": len(ep.summaries),
                "execution_paths": sum(len(s.paths) for s in ep.summaries),
                "evidence_mappings": len(em.links) if (em is not None and hasattr(em, "links")) else 0,
            },
            "modules": [
                getattr(m, "relative_path", None) or getattr(m, "module_name", str(m))
                for m in idx.modules[:40]
            ],
            "routes": [
                {
                    "method": getattr(r, "method", None),
                    "path": getattr(r, "path", None),
                    "handler": getattr(r, "handler_name", None) or getattr(r, "handler_symbol_id", None),
                }
                for r in idx.routes[:40]
            ],
            "call_edges": [
                {
                    "caller": getattr(e, "caller_id", None) or getattr(e, "caller_symbol_id", None),
                    "callee": getattr(e, "callee_id", None) or getattr(e, "callee_symbol_id", None) or getattr(e, "callee_name", None),
                    "resolution": (
                        e.resolution.value
                        if hasattr(getattr(e, "resolution", None), "value")
                        else str(getattr(e, "resolution", ""))
                    ),
                }
                for e in cg.edges[:40]
            ],
            "execution_summaries": [
                {
                    "entry": getattr(s, "entry_symbol_id", None) or getattr(s, "entry_name", None) or getattr(s, "summary_id", None),
                    "path_count": len(s.paths),
                    "truncated": bool(getattr(s, "truncated", False)),
                }
                for s in ep.summaries[:30]
            ],
            "warnings": list(res.diagnostics)[:30],
            "stages": _build_m10_stages(res),
            "limitations": [
                "Advisory deep structural analysis only: never executes candidate code.",
                "Never establishes runtime behaviour or M4 verification verdicts.",
            ],
        }

    @app.get("/api/code-intel/deep/{snapshot_id}/stages/{stage_id}/groups/{group_id}/diagnostics")
    def code_intel_group_diagnostics(
        snapshot_id: str,
        stage_id: str,
        group_id: str,
        offset: int = 0,
        limit: int = 25,
    ) -> dict[str, Any]:
        snap = snapshot_store.get(snapshot_id)
        if snap is None:
            raise HTTPException(
                status_code=404,
                detail="Analysis snapshot not found or expired. Rerun M10 Deep Analysis.",
            )
        stage_diags = snap.stage_diagnostics.get(stage_id)
        stage_groups = snap.stage_group_indices.get(stage_id)
        if stage_diags is None or stage_groups is None:
            raise HTTPException(status_code=404, detail="Unknown analysis stage.")
        indices = stage_groups.get(group_id)
        if indices is None:
            raise HTTPException(status_code=404, detail="Unknown diagnostic group for this stage.")
        if offset < 0:
            raise HTTPException(status_code=400, detail="offset must be >= 0.")
        if limit < 1 or limit > MAX_PAGE_LIMIT:
            raise HTTPException(status_code=400, detail=f"limit must be between 1 and {MAX_PAGE_LIMIT}.")

        total = len(indices)
        page_indices = indices[offset : offset + limit]
        items: list[dict[str, Any]] = []
        for rec_idx in page_indices:
            d = stage_diags[rec_idx]
            sev = getattr(d, "severity", None)
            sev_str = sev.value if hasattr(sev, "value") else str(sev or "warning")
            items.append(
                {
                    "record_index": rec_idx,
                    "diagnostic_id": str(getattr(d, "diagnostic_id", "") or ""),
                    "severity": sev_str,
                    "code": str(getattr(d, "code", "") or ""),
                    "message": str(getattr(d, "message", "") or ""),
                    "relative_path": str(getattr(d, "relative_path", "") or ""),
                    "line": getattr(d, "line", None),
                }
            )
        return {
            "snapshot_id": snapshot_id,
            "stage_id": stage_id,
            "group_id": group_id,
            "offset": offset,
            "limit": limit,
            "total": total,
            "returned": len(items),
            "has_more": (offset + len(items)) < total,
            "items": items,
        }

    @app.get("/api/code-intel/deep/{snapshot_id}/stages/{stage_id}/diagnostics/{record_index}/source")
    def code_intel_diagnostic_source(
        snapshot_id: str,
        stage_id: str,
        record_index: int,
        context: int = MAX_CONTEXT_LINES,
    ) -> dict[str, Any]:
        snap = snapshot_store.get(snapshot_id)
        if snap is None:
            raise HTTPException(
                status_code=404,
                detail="Analysis snapshot not found or expired. Rerun M10 Deep Analysis.",
            )
        stage_diags = snap.stage_diagnostics.get(stage_id)
        if stage_diags is None:
            raise HTTPException(status_code=404, detail="Unknown analysis stage.")
        if record_index < 0 or record_index >= len(stage_diags):
            raise HTTPException(status_code=404, detail="Diagnostic record index out of range.")
        if context < 0 or context > MAX_CONTEXT_LINES:
            raise HTTPException(status_code=400, detail=f"context must be between 0 and {MAX_CONTEXT_LINES}.")

        diag = stage_diags[record_index]
        rel_path = str(getattr(diag, "relative_path", "") or "")
        line = getattr(diag, "line", None)
        expected_sha = snap.module_hashes.get(rel_path.replace("\\", "/"))
        excerpt = read_safe_source_excerpt(
            snap.source_root,
            rel_path,
            line,
            expected_sha256=expected_sha,
            context=context,
        )
        return {
            "snapshot_id": snapshot_id,
            "stage_id": stage_id,
            "record_index": record_index,
            "diagnostic_id": str(getattr(diag, "diagnostic_id", "") or ""),
            **excerpt,
        }

    @app.get("/api/verification/options")
    def verification_options() -> dict[str, Any]:
        root = _require_project()
        try:
            handle = proj_svc.open_project(root)
            specs = [
                a.name for a in req_svc.list_specs(root) if not a.name.endswith("_source")
            ]
            models = [
                a.name for a in proj_svc.list_category_artifacts(root, ArtifactCategory.MODELS)
            ]
            approvals = [
                a.name for a in proj_svc.list_category_artifacts(root, ArtifactCategory.APPROVALS)
            ]
            bindings = [
                a.name for a in proj_svc.list_category_artifacts(root, ArtifactCategory.BINDINGS)
            ]
            candidates = [
                {
                    "candidate_name": c.candidate_name,
                    "target_base_url": c.target_base_url,
                    "spec_name": c.spec_name,
                    "allow_loopback": bool(c.allow_loopback),
                    "allow_private_network": bool(c.allow_private_network),
                    "config_fingerprint": c.config_fingerprint,
                }
                for c in cand_svc.list_candidates(root)
            ]
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "project_name": handle.metadata.project_name,
            "default_target_base_url": handle.config.target_base_url,
            "specs": specs,
            "models": models,
            "approvals": approvals,
            "bindings": bindings,
            "candidates": candidates,
            "requires_explicit_confirmation": True,
            "execution_layer": "M2 Deterministic HTTP Runner",
            "verdict_authority": "M4 Independent Verification Oracle",
        }

    @app.post("/api/verification/run")
    def run_verification_endpoint(payload: VerificationRunPayload) -> dict[str, Any]:
        root = _require_project()
        if not payload.explicit_confirm:
            raise HTTPException(
                status_code=400,
                detail="Explicit user confirmation (explicit_confirm=true) is required before running M2 verification.",
            )
        run_name = payload.run_name.strip() if payload.run_name else None
        bindings_name = payload.bindings_name.strip() if payload.bindings_name else None
        cand_cfg_name = (
            payload.candidate_config_name.strip() if payload.candidate_config_name else None
        )
        try:
            record = ver_svc.run_verification(
                root,
                spec_name=payload.spec_name.strip(),
                candidate_name=payload.candidate_name.strip(),
                approval_name=payload.approval_name.strip(),
                bindings_name=bindings_name,
                candidate_config_name=cand_cfg_name,
                setup_authorized=bool(payload.setup_authorized),
                run_name=run_name,
            )
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceApprovalError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        resolved_id = run_name or record.workflow_id
        return _serialize_run_detail(resolved_id, record)

    @app.get("/api/runs")
    def list_runs_endpoint() -> dict[str, Any]:
        root = _require_project()
        try:
            run_artifacts = ver_svc.list_runs(root)
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        items: list[dict[str, Any]] = []
        for art in run_artifacts:
            try:
                rec = ver_svc.load_run(root, art.name)
                is_finished = rec.verification_report is not None
                verdict = (
                    rec.verification_report.overall_verdict.value
                    if is_finished
                    else "unfinished"
                )
                items.append(
                    {
                        "run_id": art.name,
                        "workflow_id": rec.workflow_id,
                        "spec_id": rec.spec_id,
                        "status": rec.status.value,
                        "is_finished": is_finished,
                        "overall_verdict": verdict,
                        **_summarize_run_verdicts(rec),
                        "has_assertion_meta": rec.assertion_meta_ref is not None,
                        "recorded_at": (
                            rec.recorded_at.isoformat()
                            if hasattr(rec, "recorded_at") and rec.recorded_at
                            else None
                        ),
                    }
                )
            except ServiceError:
                items.append(
                    {
                        "run_id": art.name,
                        "status": "invalid",
                        "is_finished": False,
                        "overall_verdict": "invalid",
                        "error": "Persisted run record failed validation.",
                    }
                )
        items.sort(
            key=lambda item: (item.get("recorded_at") or "", item.get("run_id") or ""),
            reverse=True,
        )
        return {"runs": items}

    @app.get("/api/runs/{run_id}")
    def get_run_endpoint(run_id: str) -> dict[str, Any]:
        root = _require_project()
        try:
            record = ver_svc.load_run(root, run_id)
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        req_texts = _load_matching_requirement_texts(req_svc, root, record)
        return _serialize_run_detail(run_id, record, requirement_texts=req_texts)

    @app.post("/api/coverage/analyze")
    def analyze_coverage_endpoint(payload: CoverageAnalyzePayload) -> dict[str, Any]:
        root = _require_project()
        spec_name = _validate_safe_artifact_name(payload.spec_name, "spec_name")
        run_name = _validate_safe_artifact_name(payload.run_name, "run_name")
        src_path: Path | None = None
        if payload.source_id and payload.source_id.strip():
            _label, src_path = _resolve_source_id(payload.source_id)

        try:
            result = cov_svc.analyze(
                root,
                spec_name=spec_name,
                run_name=run_name,
                source_root=src_path,
                include_plan=bool(payload.include_plan),
            )
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        m = result.matrix
        weak_total = 0
        mod_total = 0
        strong_total = 0
        suff_counts: dict[str, int] = {
            "sufficient": 0,
            "partial": 0,
            "insufficient": 0,
            "unexercised": 0,
        }
        reqs: list[dict[str, Any]] = []
        for req in m.requirements:
            weak_total += req.weak_assertion_count
            mod_total += req.moderate_assertion_count
            strong_total += req.strong_assertion_count
            skey = req.evidence_sufficiency.value
            suff_counts[skey] = suff_counts.get(skey, 0) + 1
            reqs.append(
                {
                    "requirement_id": req.requirement_id,
                    "m4_verdict": req.m4_verdict,
                    "m4_implementation_status": req.m4_implementation_status,
                    "evidence_sufficiency": skey,
                    "weak_assertion_count": req.weak_assertion_count,
                    "moderate_assertion_count": req.moderate_assertion_count,
                    "strong_assertion_count": req.strong_assertion_count,
                    "total_assertions": (
                        req.weak_assertion_count
                        + req.moderate_assertion_count
                        + req.strong_assertion_count
                    ),
                    "advisory_note": req.advisory_note,
                }
            )

        gaps = [
            {
                "gap_id": g["gap"]["gap_id"],
                "certainty": g["certainty"],
                "kind": g["gap"]["kind"],
                "requirement_id": g["gap"].get("requirement_id"),
                "description": g["gap"]["description"],
            }
            for g in result.classified_gaps
        ]

        return {
            "coverage_id": m.coverage_id,
            "spec_id": m.spec_id,
            "run_id": run_name,
            "advisory_only": True,
            "verdict_authority": "M4 Independent Verification Oracle",
            "assertion_meta_status": result.assertion_meta_status,
            "strength_totals": {
                "strong": strong_total,
                "moderate": mod_total,
                "weak": weak_total,
            },
            "sufficiency_counts": suff_counts,
            "requirements": reqs,
            "gaps": gaps,
            "warnings": list(result.warnings),
        }

    @app.get("/api/wizard/models")
    def wizard_list_models() -> dict[str, Any]:
        """List installed local Ollama models (loopback only)."""
        try:
            with httpx.Client(
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(5.0),
            ) as client:
                resp = client.get(f"{_WIZARD_OLLAMA_BASE_URL}/api/tags")
        except httpx.TimeoutException:
            return {
                "available": False,
                "models": [],
                "default_model": None,
                "timeout_s": int(_WIZARD_OLLAMA_TIMEOUT_S),
                "error": "Your local AI (Ollama) took too long to respond.",
            }
        except httpx.HTTPError:
            return {
                "available": False,
                "models": [],
                "default_model": None,
                "timeout_s": int(_WIZARD_OLLAMA_TIMEOUT_S),
                "error": "Your local AI (Ollama) is not running. Start Ollama and try again.",
            }
        if resp.status_code != 200:
            return {
                "available": False,
                "models": [],
                "default_model": None,
                "timeout_s": int(_WIZARD_OLLAMA_TIMEOUT_S),
                "error": "Your local AI (Ollama) returned an unexpected response.",
            }
        try:
            payload = resp.json()
        except ValueError:
            return {
                "available": False,
                "models": [],
                "default_model": None,
                "timeout_s": int(_WIZARD_OLLAMA_TIMEOUT_S),
                "error": "Could not read the list of models from Ollama.",
            }
        models: list[str] = []
        for entry in payload.get("models", []) if isinstance(payload, dict) else []:
            if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"].strip():
                models.append(entry["name"].strip())
        if not models:
            return {
                "available": True,
                "models": [],
                "default_model": None,
                "timeout_s": int(_WIZARD_OLLAMA_TIMEOUT_S),
                "error": "Ollama is running, but no models are installed yet.",
            }
        preferred = _WIZARD_PREFERRED_MODEL if _WIZARD_PREFERRED_MODEL in models else models[0]
        return {
            "available": True,
            "models": models,
            "default_model": preferred,
            "timeout_s": int(_WIZARD_OLLAMA_TIMEOUT_S),
            "error": None,
        }

    @app.post("/api/wizard/requirements/analyze")
    def wizard_analyze_requirements(payload: WizardAnalyzePayload) -> dict[str, Any]:
        root = _require_project()
        rules_text = payload.rules_text.strip()
        if not rules_text:
            raise HTTPException(status_code=400, detail="Write at least one rule before continuing.")

        selected_model = (payload.model or "").strip()
        if not selected_model:
            info = wizard_list_models()
            if not info["available"] or not info["default_model"]:
                raise HTTPException(
                    status_code=503,
                    detail=info["error"] or "Your local AI (Ollama) is not ready.",
                )
            selected_model = info["default_model"]

        spec_name = _auto_artifact_name("rules")
        provider = OllamaProvider(
            LLMConfig(
                provider="ollama",
                model=selected_model,
                base_url=_WIZARD_OLLAMA_BASE_URL,
                timeout_s=_WIZARD_OLLAMA_TIMEOUT_S,
                allow_cloud_fallback=False,
            )
        )
        try:
            result = req_svc.analyze_requirements(
                root,
                rules_text,
                provider,
                spec_name=spec_name,
                overwrite=False,
            )
        except ServiceExecutionError as exc:
            msg = str(exc).lower()
            if "timed out" in msg or "timeout" in msg:
                detail = "The local AI took too long to reply. Try a smaller model or shorter rules."
            elif "connect" in msg or "refused" in msg or "unreachable" in msg:
                detail = "Your local AI (Ollama) is not running. Start Ollama and try again."
            else:
                detail = "The local AI could not read these rules. Try rephrasing each rule on its own line."
            raise HTTPException(status_code=502, detail=detail) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            _logger.exception("Unexpected error in wizard_analyze_requirements")
            raise HTTPException(status_code=500, detail=_WIZARD_UNEXPECTED_MSG) from exc

        if not result.spec.requirements:
            raise HTTPException(status_code=400, detail=_WIZARD_NO_RULES_MSG)

        try:
            ambiguities = [
                {"clarification_id": f"CLR-{idx:03d}", **item}
                for idx, item in enumerate(
                    req_svc.list_open_ambiguities(root, spec_name=result.spec_name),
                    start=1,
                )
            ]
            return {
                "spec_name": result.spec_name,
                "spec_id": result.spec.spec_id,
                "model_used": selected_model,
                "timeout_s": int(_WIZARD_OLLAMA_TIMEOUT_S),
                "requirement_count": len(result.spec.requirements),
                "ambiguity_count": len(ambiguities),
                "ambiguities": ambiguities,
                "requirements": [
                    {
                        "requirement_id": r.requirement_id,
                        "title": r.title,
                        "original_text": r.source_span.excerpt,
                        "status": r.status.value,
                    }
                    for r in result.spec.requirements
                ],
            }
        except HTTPException:
            raise
        except Exception as exc:
            _logger.exception("Unexpected error serializing wizard_analyze_requirements response")
            raise HTTPException(status_code=500, detail=_WIZARD_UNEXPECTED_MSG) from exc

    @app.get("/api/wizard/requirements/{spec_name}/ambiguities")
    def wizard_get_ambiguities(spec_name: str) -> dict[str, Any]:
        root = _require_project()
        clean_name = _validate_safe_artifact_name(spec_name, "spec_name")
        try:
            raw_ambs = req_svc.list_open_ambiguities(root, spec_name=clean_name)
            ambiguities = [
                {"clarification_id": f"CLR-{idx:03d}", **item}
                for idx, item in enumerate(raw_ambs, start=1)
            ]
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            _logger.exception("Unexpected error in wizard_get_ambiguities")
            raise HTTPException(status_code=500, detail=_WIZARD_UNEXPECTED_MSG) from exc
        return {
            "spec_name": clean_name,
            "ambiguity_count": len(ambiguities),
            "ambiguities": ambiguities,
        }

    @app.post("/api/wizard/requirements/{spec_name}/clarify")
    def wizard_clarify_requirements(
        spec_name: str,
        payload: WizardClarifyPayload,
    ) -> dict[str, Any]:
        root = _require_project()
        clean_name = _validate_safe_artifact_name(spec_name, "spec_name")

        # Never silently drop a typed answer or allow an unticked/missing target_field
        for item in payload.answers:
            if item.answer.strip() and not item.resolved:
                raise HTTPException(
                    status_code=400,
                    detail="You typed an answer without ticking 'I've answered this'. Tick the box or clear the answer before saving.",
                )
            if item.resolved and not item.answer.strip():
                raise HTTPException(
                    status_code=400,
                    detail="A ticked question is missing its answer. Please type an answer or untick it.",
                )
            if item.resolved and not item.target_field:
                raise HTTPException(
                    status_code=400,
                    detail="Please choose which part of the rule your answer is about.",
                )

        selected = [item for item in payload.answers if item.resolved and item.answer.strip()]
        if not selected:
            raise HTTPException(
                status_code=400,
                detail="Please fill in an answer, choose which part it is about, and tick 'I've answered this'.",
            )

        try:
            current_spec = req_svc.load_spec(root, clean_name)
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        used_ids, next_num = _next_clarification_state(current_spec)
        resolved_items: list[dict[str, Any]] = []
        for item in selected:
            while f"CLR-{next_num:03d}" in used_ids:
                next_num += 1
            cid = f"CLR-{next_num:03d}"
            used_ids.add(cid)
            next_num += 1
            entry = item.model_dump()
            entry["clarification_id"] = cid
            resolved_items.append(entry)

        out_name = _auto_artifact_name(f"{clean_name}_c")
        try:
            res = req_svc.apply_clarification_dicts(
                root,
                resolved_items,
                spec_name=clean_name,
                output_spec_name=out_name,
                overwrite=False,
            )
            rem_used, rem_next = _next_clarification_state(res.spec)
            remaining: list[dict[str, Any]] = []
            for item in req_svc.list_open_ambiguities(root, spec_name=res.spec_name):
                while f"CLR-{rem_next:03d}" in rem_used:
                    rem_next += 1
                remaining.append({"clarification_id": f"CLR-{rem_next:03d}", **item})
                rem_next += 1
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            _logger.exception("Unexpected error in wizard_clarify_requirements")
            raise HTTPException(status_code=500, detail=_WIZARD_UNEXPECTED_MSG) from exc
        return {
            "spec_name": res.spec_name,
            "source_spec_name": clean_name,
            "ambiguity_count": len(remaining),
            "ambiguities": remaining,
        }

    @app.get("/api/wizard/checks/template/{spec_name}")
    def wizard_checks_template(spec_name: str) -> dict[str, Any]:
        root = _require_project()
        clean_name = _validate_safe_artifact_name(spec_name, "spec_name")
        try:
            return checks_svc.build_template_payload(root, spec_name=clean_name)
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            _logger.exception("Unexpected error in wizard_checks_template")
            raise HTTPException(status_code=500, detail=_WIZARD_UNEXPECTED_MSG) from exc

    @app.get("/api/reports")
    def list_reports_endpoint() -> dict[str, Any]:
        root = _require_project()
        try:
            files = rep_svc.list_reports(root)
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        safe_files = [
            f for f in files if _SAFE_DOWNLOAD_RE.match(f) and (f.endswith(".json") or f.endswith(".md"))
        ]
        return {
            "supported_formats": ["json", "markdown"],
            "reports": [
                {
                    "filename": f,
                    "format": "json" if f.endswith(".json") else "markdown",
                }
                for f in safe_files
            ],
        }

    @app.post("/api/reports/generate")
    def generate_report_endpoint(payload: ReportGeneratePayload) -> dict[str, Any]:
        root = _require_project()
        run_name = _validate_safe_artifact_name(payload.run_name, "run_name")
        try:
            record = ver_svc.load_run(root, run_name)
            if payload.format == "json":
                out_path = rep_svc.export_run_json(root, run_name, overwrite=payload.overwrite)
                preview_text = out_path.read_text(encoding="utf-8")
                content_type = "application/json"
            else:
                out_path, preview_text = rep_svc.export_run_markdown(
                    root, run_name, overwrite=payload.overwrite
                )
                content_type = "text/markdown"
        except ServiceNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        overall = (
            record.verification_report.overall_verdict.value
            if record.verification_report is not None
            else "none"
        )
        return {
            "filename": out_path.name,
            "format": payload.format,
            "content_type": content_type,
            "run_id": run_name,
            "workflow_id": record.workflow_id,
            "spec_id": record.spec_id,
            "overall_verdict": overall,
            "verdict_authority": "M4 Independent Verification Oracle",
            "assertion_meta_ref": record.assertion_meta_ref,
            "download_url": f"/api/reports/download/{out_path.name}",
            "preview_text": preview_text,
        }

    @app.get("/api/reports/download/{filename}")
    def download_report_endpoint(filename: str) -> Response:
        root = _require_project()
        if (
            not _SAFE_DOWNLOAD_RE.match(filename)
            or ".." in filename
            or not (filename.endswith(".json") or filename.endswith(".md"))
        ):
            raise HTTPException(status_code=400, detail="Invalid report filename.")
        reports_dir = (root / ArtifactCategory.REPORTS.value).resolve()
        candidate = (reports_dir / filename).resolve()
        if candidate.parent != reports_dir or not candidate.is_file():
            raise HTTPException(status_code=404, detail="Report file not found.")
        media_type = (
            "application/json"
            if filename.endswith(".json")
            else "text/markdown; charset=utf-8"
        )
        return FileResponse(
            candidate,
            media_type=media_type,
            filename=filename,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return app


def _serialize_assertion(a: Any) -> dict[str, Any]:
    ev = a.evidence
    return {
        "assertion_id": a.assertion_id,
        "claim_ref": a.claim_ref,
        "verdict": a.verdict.value,
        "reason": a.reason,
        "redacted_placeholder_observed": bool(getattr(a, "redacted_placeholder_observed", False)),
        "evidence": (
            {
                "sequence_id": ev.sequence_id,
                "step_id": ev.step_id,
                "status_code": ev.status_code,
                "error": ev.error,
                "aborted": bool(ev.aborted),
                "detail": ev.detail,
            }
            if ev is not None
            else None
        ),
    }


def _next_clarification_state(spec: Any) -> tuple[set[str], int]:
    used: set[str] = set()
    max_num = 0
    for rec in getattr(spec, "clarifications_applied", ()) or ():
        cid = str(getattr(rec, "clarification_id", "")).strip()
        if cid:
            used.add(cid)
            m = re.fullmatch(r"CLR-(\d+)", cid)
            if m:
                max_num = max(max_num, int(m.group(1)))
    return used, max_num + 1


def _auto_artifact_name(prefix: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    suffix = secrets.token_hex(2)
    return f"{prefix}_{stamp}_{suffix}"


def _summarize_run_verdicts(rec: Any) -> dict[str, Any]:
    """Compute read-only presentation summary without changing stored M4 verdicts."""
    report = rec.verification_report
    counts: dict[str, int] = {
        "pass": 0,
        "fail": 0,
        "insufficient_evidence": 0,
        "blocked_by_spec": 0,
        "not_evaluable": 0,
    }
    if report is None:
        return {
            "verdict_counts": counts,
            "requirement_count": 0,
            "all_rules_pass": False,
        }
    rvs = list(report.requirement_results)
    for rv in rvs:
        key = rv.verdict.value
        counts[key] = counts.get(key, 0) + 1
    gvs = list(getattr(report, "global_invariant_results", ()))
    all_rules_pass = (
        report.overall_verdict.value == "pass"
        and bool(rvs)
        and all(rv.verdict.value == "pass" for rv in rvs)
        and all(gv.verdict.value == "pass" for gv in gvs)
    )
    return {
        "verdict_counts": counts,
        "requirement_count": len(rvs),
        "all_rules_pass": all_rules_pass,
    }


def _load_matching_requirement_texts(
    req_svc: RequirementReviewService,
    root: Path,
    record: Any,
) -> dict[str, str]:
    """Return original requirement texts only if a saved spec matches this run's ID and hashes."""
    target_spec_id = getattr(record, "spec_id", None)
    if not target_spec_id:
        return {}
    report = getattr(record, "verification_report", None)
    rec_hashes = tuple(getattr(record, "spec_hashes", ()) or ())
    expected_hashes: tuple[str, str] | None = None
    if len(rec_hashes) == 2 and all(rec_hashes):
        expected_hashes = (str(rec_hashes[0]), str(rec_hashes[1]))
    elif report is not None and getattr(report, "original_text_sha256", None) and getattr(report, "normalized_text_sha256", None):
        expected_hashes = (str(report.original_text_sha256), str(report.normalized_text_sha256))
    if expected_hashes is None:
        return {}

    try:
        artifacts = [a for a in req_svc.list_specs(root) if not a.name.endswith("_source")]
    except ServiceError:
        return {}

    for art in artifacts:
        try:
            spec = req_svc.load_spec(root, art.name)
        except ServiceError:
            continue
        if spec.spec_id != target_spec_id:
            continue
        if (str(spec.original_text_sha256), str(spec.normalized_text_sha256)) != expected_hashes:
            continue
        out: dict[str, str] = {}
        for req in spec.requirements:
            span = getattr(req, "source_span", None)
            excerpt = getattr(span, "excerpt", None)
            if isinstance(excerpt, str) and excerpt.strip():
                out[req.requirement_id] = excerpt.strip()
        return out
    return {}


def _serialize_run_detail(
    run_id: str,
    rec: Any,
    *,
    requirement_texts: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    report = rec.verification_report
    verdict_summary = _summarize_run_verdicts(rec)
    requirements: list[dict[str, Any]] = []
    if report is not None:
        for rv in report.requirement_results:
            requirements.append(
                {
                    "requirement_id": rv.requirement_id,
                    "title": rv.title,
                    "original_text": requirement_texts.get(rv.requirement_id) if requirement_texts else None,
                    "spec_status": rv.spec_status.value,
                    "verdict": rv.verdict.value,
                    "implementation_status": rv.implementation_status.value,
                    "summary": rv.summary,
                    "authoritative_claim_count": rv.authoritative_claim_count,
                    "unmapped_authoritative_claims": list(rv.unmapped_authoritative_claims),
                    "setup_assertions": [_serialize_assertion(a) for a in rv.setup_assertion_results],
                    "target_assertions": [_serialize_assertion(a) for a in rv.target_assertion_results],
                    "attested_conditions": [
                        {
                            "claim_ref": att.claim_ref,
                            "reviewer_id": att.reviewer_id,
                            "request_sha256": att.request_sha256,
                            "claim_text": att.claim_text,
                            "rationale": att.rationale,
                            "status_label": (
                                f"confirmed by reviewer {att.reviewer_id}, not verified by SpecTrace"
                            ),
                        }
                        for att in getattr(rv, "attested_conditions", ())
                    ],
                }
            )
    return {
        "run_id": run_id,
        "workflow_id": rec.workflow_id,
        "spec_id": rec.spec_id,
        **verdict_summary,
        "status": rec.status.value,
        "verdict_authority": "M4 Independent Verification Oracle",
        "is_finished": report is not None,
        "overall_verdict": report.overall_verdict.value if report is not None else "unfinished",
        "report_id": report.report_id if report is not None else None,
        "model_approval_verified": bool(rec.model_approval_verified),
        "assertion_meta_ref": rec.assertion_meta_ref,
        "assertion_meta_sha256": rec.assertion_meta_sha256,
        "recorded_at": (
            rec.recorded_at.isoformat()
            if hasattr(rec, "recorded_at") and rec.recorded_at
            else None
        ),
        "requirements": requirements,
        "diagnostics": [str(d) for d in rec.diagnostics[:30]],
    }


def _group_stage_diagnostics(stage_id: str, diagnostics: Any) -> dict[str, Any]:
    from featureguard.code_intel.diagnostic_summary import aggregate_stage_diagnostics

    counts: dict[str, int] = {}
    examples: dict[str, str] = {}
    total = 0
    for diag in diagnostics or ():
        total += 1
        code = getattr(diag, "code", None) or "DIAGNOSTIC"
        counts[code] = counts.get(code, 0) + 1
        if code not in examples and len(examples) < 12:
            msg = getattr(diag, "message", None)
            if isinstance(msg, str) and msg.strip():
                examples[code] = msg[:240]
    summary = aggregate_stage_diagnostics(stage_id, list(diagnostics or ()))
    return {
        "total": total,
        "counts_by_code": dict(sorted(counts.items())),
        "examples": examples,
        "summary": summary.to_dict(),
    }


def _derive_stage_status(
    *,
    complete: bool | None,
    truncated: bool | None,
    skipped: bool = False,
) -> str:
    """Derive honest stage status without inferring completion from truncated=False."""
    if skipped:
        return "skipped"
    if truncated is True:
        return "incomplete"
    if complete is True:
        return "complete"
    if complete is False:
        return "incomplete"
    if truncated is False:
        return "not_truncated"
    return "unknown"


def _build_m10_stages(res: Any) -> list[dict[str, Any]]:
    idx = res.codebase_index
    cg = res.call_graph
    df = res.data_flow
    ep = res.exec_paths
    em = res.evidence_mapping

    idx_truncated = bool(idx.truncated)
    idx_status = _derive_stage_status(complete=None, truncated=idx_truncated)
    stages: list[dict[str, Any]] = [
        {
            "stage_id": "codebase_index",
            "display_name": "Codebase Index (M10.2)",
            "status": idx_status,
            "complete": None,
            "truncated": idx_truncated,
            "observed": {
                "modules": len(idx.modules),
                "symbols": len(idx.symbols),
                "routes": len(idx.routes),
                "diagnostics": len(idx.diagnostics),
            },
            "limits": None,
            "diagnostics": _group_stage_diagnostics("codebase_index", idx.diagnostics),
            "explanation": (
                "Codebase index was truncated by resource limits."
                if idx_truncated
                else "Not truncated; explicit completion status is not exposed by CodebaseIndex."
            ),
        },
        {
            "stage_id": "call_graph",
            "display_name": "Call Graph (M10.3)",
            "status": _derive_stage_status(complete=bool(cg.is_complete), truncated=bool(cg.truncated)),
            "complete": bool(cg.is_complete),
            "truncated": bool(cg.truncated),
            "observed": {
                "nodes": len(cg.nodes),
                "edges": len(cg.edges),
                "diagnostics": len(cg.diagnostics),
                "unresolved_edges": int(cg.unresolved_edge_count),
            },
            "limits": {
                "max_nodes": cg.limits.max_nodes,
                "max_edges": cg.limits.max_edges,
                "max_diagnostics": cg.limits.max_diagnostics,
            },
            "diagnostics": _group_stage_diagnostics("call_graph", cg.diagnostics),
            "explanation": (
                "Call graph was truncated by resource limits."
                if cg.truncated
                else (
                    "Call graph completed within configured limits."
                    if cg.is_complete
                    else "Call graph is incomplete."
                )
            ),
        },
        {
            "stage_id": "data_flow",
            "display_name": "Data Flow (M10.4)",
            "status": _derive_stage_status(complete=bool(df.is_complete), truncated=bool(df.truncated)),
            "complete": bool(df.is_complete),
            "truncated": bool(df.truncated),
            "observed": {
                "nodes": len(df.nodes),
                "edges": len(df.edges),
                "diagnostics": len(df.diagnostics),
            },
            "limits": {
                "max_nodes": df.limits.max_nodes,
                "max_edges": df.limits.max_edges,
                "max_expressions_per_function": df.limits.max_expressions_per_function,
                "max_diagnostics": df.limits.max_diagnostics,
            },
            "diagnostics": _group_stage_diagnostics("data_flow", df.diagnostics),
            "explanation": (
                "Data-flow analysis was truncated by configured resource limits."
                if df.truncated
                else (
                    "Data-flow analysis completed within configured limits."
                    if df.is_complete
                    else "Data-flow analysis is incomplete."
                )
            ),
        },
        {
            "stage_id": "exec_paths",
            "display_name": "Execution Paths (M10.5)",
            "status": _derive_stage_status(complete=bool(ep.is_complete), truncated=bool(ep.truncated)),
            "complete": bool(ep.is_complete),
            "truncated": bool(ep.truncated),
            "observed": {
                "summaries": len(ep.summaries),
                "paths": int(ep.total_paths),
                "nodes": int(ep.total_nodes),
                "edges": int(ep.total_edges),
                "diagnostics": len(ep.diagnostics),
            },
            "limits": {
                "max_nodes": ep.limits.max_nodes,
                "max_edges": ep.limits.max_edges,
                "max_paths_per_entry": ep.limits.max_paths_per_entry,
                "max_diagnostics": ep.limits.max_diagnostics,
            },
            "diagnostics": _group_stage_diagnostics("exec_paths", ep.diagnostics),
            "explanation": (
                "Execution-path analysis was truncated by configured resource limits."
                if ep.truncated
                else (
                    "Execution-path analysis completed within configured limits."
                    if ep.is_complete
                    else "Execution-path analysis is incomplete."
                )
            ),
        },
    ]

    if em is None:
        stages.append(
            {
                "stage_id": "evidence_mapping",
                "display_name": "Evidence Mapping (M10.6)",
                "status": _derive_stage_status(complete=None, truncated=None, skipped=True),
                "complete": None,
                "truncated": None,
                "observed": {},
                "limits": None,
                "diagnostics": {"total": 0, "counts_by_code": {}, "examples": {}},
                "explanation": "Skipped because no ExpectedBehaviourSpec was selected.",
            }
        )
    else:
        em_truncated = bool(getattr(em, "truncated", False))
        raw_complete = getattr(em, "is_complete", None)
        em_complete = bool(raw_complete) if raw_complete is not None else None
        em_diags = getattr(em, "diagnostics", ())
        stages.append(
            {
                "stage_id": "evidence_mapping",
                "display_name": "Evidence Mapping (M10.6)",
                "status": _derive_stage_status(complete=em_complete, truncated=em_truncated),
                "complete": em_complete,
                "truncated": em_truncated,
                "observed": {
                    "links": len(em.links) if hasattr(em, "links") else 0,
                    "diagnostics": len(em_diags),
                },
                "limits": None,
                "diagnostics": _group_stage_diagnostics("evidence_mapping", em_diags),
                "explanation": (
                    "Evidence mapping was truncated by resource limits."
                    if em_truncated
                    else (
                        "Requirement-to-code advisory evidence mapping completed."
                        if em_complete is True
                        else (
                            "Requirement-to-code advisory evidence mapping is incomplete."
                            if em_complete is False
                            else "Not truncated; explicit completion status is not exposed by EvidenceMappingReport."
                        )
                    )
                ),
            }
        )
    return stages


def _serialize_project_info(info: Any, root_path: Path) -> dict[str, Any]:
    return {
        "project_name": info.project_name,
        "project_id": info.project_id,
        "schema_version": info.schema_version,
        "root_path": str(root_path),
        "artifact_counts": dict(getattr(info, "artifact_counts", {})),
        "validation_ok": True,
    }
