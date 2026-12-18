# FeatureGuard M9.4 — Advisory Code Intelligence CLI: Architecture & Readiness Audit

**Date:** 2026-12-18  
**Git Baseline:** Branch `master`, HEAD `78d068c4d4609f1b33509704baba1a7277bae042` (clean working tree)  
**Mode:** Audit & Planning Only (Zero source, test, config, or workflow modifications)

---

## 1. Executive Summary

FeatureGuard's M5 Static Code Intelligence engine (`src/featureguard/code_intel/`) is complete, defensively bounded, and already wired into `orchestrator.py:814` (`analyze_codebase_with_traceability`). However, **zero M5 capabilities are currently exposed through `src/featureguard/services/` or `src/featureguard/cli/`**.

M9.4 can expose safe, strictly advisory source inspection, route/symbol/dependency listing, requirement-to-code traceability, bounded evidence inspection, and JSON/Markdown report export by:
1. Adding a thin `CodeIntelService` in `src/featureguard/services/code_intel_service.py` that delegates directly to `analyze_codebase` / `analyze_codebase_with_traceability` and `RequirementReviewService.load_spec`.
2. Registering a new `featureguard code` command group in `src/featureguard/cli/parser.py` and `src/featureguard/cli/commands/code.py`, adhering to the strict CLI -> Services boundary (`test_cli_delegates_to_services_without_direct_engine_imports`).
3. Preserving every M3, M4, M6, and M7 authority boundary: M5 output remains strictly advisory (`EvidenceOrigin.OBSERVED_FACT` / `INFERRED_RELATIONSHIP`) and never produces M4 verdicts, auto-approves models, or executes candidate code.

---

## 2. Existing M5 Architecture & Verified Capabilities

### Public Interfaces (`src/featureguard/code_intel/__init__.py`)
- `ScannerLimits` (`config.py:39-66`): Immutable limits (`max_files=500`, `max_file_bytes=256 KiB`, `max_total_bytes=8 MiB`, `max_depth=12`, `max_ast_nodes=20_000`, `max_ast_depth=128`, `max_format_chars=200`, `max_excerpt_chars=300`, `ignored_dirs`).
- `scan_project(root_path, limits=None) -> ScanResult` (`scanner.py:120`): Defensive Python-only filesystem scanner. Handles symlink/reparse-point rejection, Windows cloud placeholder skipping, bounded reads, `lstat`/`fstat` snapshot consistency (`snapshot_consistent`), deterministic traversal, and raises `CodeScanError` (`scanner.py:31`) on fatal root/config errors.
- `extract_ast_evidence(scan_res, limits=None) -> ASTExtractionResult` (`ast_extractor.py`): Static `ast.parse` extraction (never imports or executes candidate modules) producing `SymbolEvidence` (`module`, `class`, `function`, `async_function`, `method`, `async_method`), `SchemaEvidence` (conservative Pydantic models with `FieldRequiredness`: `required`/`optional`/`undetermined`), and `DependencyEdge` (`DependencyKind.IMPORT` only).
- `extract_framework_routes(ast_res, limits=None) -> RouteExtractionResult` (`framework_routes.py`): Static extraction of FastAPI and Flask routes (`FrameworkKind.FASTAPI`, `FrameworkKind.FLASK`, `FrameworkKind.UNKNOWN`), `http_method`, `path`, `handler_qualified_name`, `request_schema_names`, `response_schema_name`, `status_code_hint`.
- `suggest_traceability(spec, evidence) -> tuple[TraceabilityLink, ...]` (`traceability.py`): Deterministic lexical/structural matcher linking `AtomicRequirement`s to `route` or `symbol` targets with `MatchStrength` (`weak`, `moderate`, `strong`), `match_reasons`, and `origin=EvidenceOrigin.INFERRED_RELATIONSHIP` (`models.py:310-331`).
- `analyze_codebase(root_path, limits=None) -> CodeEvidence` (`pipeline.py:29-49`) & `analyze_codebase_with_traceability(root_path, spec=None, limits=None) -> CodeAnalysisResult` (`pipeline.py:52-60`).

### Supported Languages, Frameworks & Limitations (Verified)
- **Language:** Python `.py` files only.
- **Frameworks:** FastAPI and Flask route decorators (unknown route-like decorators are recorded as `FrameworkKind.UNKNOWN` / issues).
- **Dependencies:** Module `IMPORT` edges only (`DependencyKind.IMPORT` in `models.py:76-79`), not call graphs or runtime dependency injection.
- **Schema extraction:** Static Pydantic class/field heuristics only.
- **Traceability:** Heuristic lexical/structural `MatchStrength` (`weak`/`moderate`/`strong`); does **not** compute numeric confidence percentages and does **not** prove implementation correctness.

---

## 3. Existing CLI & Service Integration Opportunities

- **CLI Parser & Dispatcher:** `src/featureguard/cli/parser.py` uses `_FeatureGuardArgumentParser` + `RawDescriptionHelpFormatter`; `src/featureguard/cli/main.py` instantiates services and maps `ServiceError` subclasses (`ServiceNotFoundError`, `ServiceValidationError`, `ServiceExecutionError`, etc.) to `ExitCode` (`0..4`) with M9.3C.1 `hint` recovery guidance.
- **Boundary Enforcement:** `tests/unit/test_cli.py::test_cli_delegates_to_services_without_direct_engine_imports` forbids `src/featureguard/cli/` from importing `code_intel` or `project` directly. All M5 orchestration must live in `src/featureguard/services/`.
- **Workspace Reuse:** `ArtifactCategory.ARTIFACTS` (`"artifacts"`) and `ArtifactCategory.REPORTS` (`"reports"`) already exist in `src/featureguard/project/models.py:35-45` (`REQUIRED_PROJECT_DIRS`), allowing M9.4 to persist advisory code-intel snapshots and reports without breaking `project validate` on existing workspaces!
- **Optional Workspace Mode:** Unlike `verify`, inspecting a candidate directory (`featureguard code inspect --source <dir>`) can work **either** inside an initialized workspace (needed for `requirements` traceability or workspace report persistence) **or** standalone without a FeatureGuard workspace (just like `doctor` and `config show`).

---

## 4. Identified Gaps

1. **No Service Layer Wrapper:** `src/featureguard/services/` has no `CodeIntelService` or serialization helpers for `CodeEvidence` / `TraceabilityLink` / `CodeAnalysisResult` (`serialization.py` only has M3/M4/M6/M7/RunRecord serializers).
2. **No CLI Entry Point:** `parser.py` has no `code` command group.
3. **Unmapped Requirements Calculation:** `CodeAnalysisResult.traceability_links` lists matched `(requirement_id -> target_kind:target_id)` links, but does not directly emit the list of `AtomicRequirement`s that have zero links (`unmapped_requirement_ids`) — this must be derived deterministically in `CodeIntelService` by comparing `spec.requirements` against `{link.requirement_id for link in result.traceability_links}`.
4. **Evidence Lookup Helper:** `TraceabilityLink` references `target_kind` (`"route"` or `"symbol"`) and `target_id` (`route_id` or `symbol_id`), which the service layer should resolve to the matching `RouteEvidence` / `SymbolEvidence` `CodeLocation` (bounded `excerpt`, `relative_path`, `line_start..line_end`, `file_sha256`).
5. **Ruff / CodeScanError Mapping:** `CodeScanError` (`scanner.py:31`) needs explicit mapping in `CodeIntelService` to `ServiceValidationError` / `ServiceExecutionError` so `main.py` emits clear `ExitCode`s and recovery hints.

---

## 5. Proposed CLI Command Structure

Add one cohesive command group `featureguard code` with four subcommands (matching existing `requirements` / `model` / `bindings` / `report` conventions):

1. **`featureguard code inspect --source <dir> [--spec <name>] [--framework fastapi|flask|unknown] [--limit <n>] [--save-as <name>] [--overwrite]`**
   - Scans `--source <dir>` statically via `CodeIntelService.analyze_source(...)`.
   - Presents summary counts (files, symbols, routes, schemas, dependencies, scan issues, `truncated`, `snapshot_consistent`), discovered routes (`http_method`, `path`, `framework`, `handler_qualified_name`, `relative_path:line`), top-level functions/classes, schemas, and internal/external import dependencies.
   - If `--spec <name>` (with workspace) is provided, also runs traceability.
   - If `--save-as <name>` (with workspace) is provided, persists the serialized `CodeAnalysisResult` under `artifacts/` for fast subsequent `code trace` / `code evidence` / `code report` calls without re-scanning.
2. **`featureguard code trace [--source <dir> | --analysis <name>] [--spec <name>] [--unmapped-only]`**
   - Requires a workspace + persisted `spec` (default: `spec`) and either `--source <dir>` or a saved `--analysis <name>`.
   - Displays per-requirement traceability (`requirement_id`, `title`, matched `route`/`symbol`, `MatchStrength` (`weak`/`moderate`/`strong`), `match_reasons`, `CodeLocation` path/lines) and explicitly lists **unmapped requirements** (requirements with no `TraceabilityLink`s).
   - Clearly labels all links as **advisory (`INFERRED_RELATIONSHIP`)**.
3. **`featureguard code evidence <target_id> [--source <dir> | --analysis <name>]`**
   - Looks up a specific `route_id` or `symbol_id` (or `schema_id`) and displays its `CodeLocation` (`relative_path`, `line_start..line_end`, `file_sha256`, bounded `excerpt` already capped by `ScannerLimits.max_excerpt_chars`), signature/fields/schemas, and origin (`OBSERVED_FACT`). Never dumps full source files.
4. **`featureguard code export --format json|markdown [--source <dir> | --analysis <name>] [--spec <name>] [--out <path>] [--overwrite]`**
   - Exports a sanitized, explicitly **advisory** JSON or Markdown Code Intelligence & Traceability report (reusing `write_atomic_json_file` / safe workspace path resolution from `ReportService`, never mixing into M4 `VerificationReport`s).

---

## 6. Input & Output Contract Recommendations

- **Terminal Output:** Use `OutputWriter` (`heading`, `status_line`, `field`, `emit_guidance` from M9.3C.3). Always print an explicit banner/note: `ADVISORY STATIC EVIDENCE (M5) — Does not execute code, approve models, or establish M4 runtime verdicts.`
- **JSON Output (`--json`):** Pure deterministic JSON via `OutputWriter.emit_json`, including `"advisory": true`, `"authoritative_for_verdicts": false`, `"root_label"`, `"truncated"`, `"snapshot_consistent"`, `"counts"`, `"routes"`, `"symbols"`, `"schemas"`, `"dependencies"`, `"issues"`, and (when `spec` is supplied) `"traceability_links"` and `"unmapped_requirements"`.
- **Exit Codes:** Preserve `ExitCode` (`0..4`) strictly:
  - `0`: Analysis/export succeeded (even if `issues` or `truncated=True` are present — those are reported cleanly in output).
  - `2` (`INVALID_USAGE`): Missing `--source` and `--analysis`, conflicting flags, invalid `--out`, or existing artifact without `--overwrite`.
  - `3` (`PROJECT_INVALID`): Missing workspace (when `--spec`/`--analysis`/`--save-as` is used), missing spec/analysis artifact, invalid `--source` root (`CodeScanError`).
  - `4` (`PROVIDER_OR_EXECUTION_ERROR`): Filesystem permission errors.

---

## 7. Proposed Service-Layer Changes

1. **New `src/featureguard/services/code_intel_service.py` (`CodeIntelService`):**
   - `analyze_source(source_root, *, project_root=None, spec_name=None, limits=None, save_name=None, overwrite=False) -> CodeIntelServiceResult`
   - `load_analysis(project_root, analysis_name) -> CodeAnalysisResult`
   - `summarize_traceability(analysis: CodeAnalysisResult, spec: ExpectedBehaviourSpec) -> dict[str, Any]` (computes mapped links + `unmapped_requirements`)
   - `find_evidence(analysis: CodeAnalysisResult, target_id: str) -> dict[str, Any]` (resolves `route_id` / `symbol_id` / `schema_id` without exposing raw full files)
   - `export_report_json(...)` & `export_report_markdown(...)` (advisory M5 report export under `reports/`).
2. **Update `src/featureguard/services/models.py` & `serialization.py` & `services/__init__.py`:**
   - Add immutable `CodeIntelServiceResult` dataclass.
   - Add `serialize_code_analysis` / `deserialize_code_analysis` in `serialization.py` (strict Pydantic envelope with `schema_version=DOMAIN_SERIALIZATION_VERSION`).

---

## 8. Report Export Design

- Reuse `write_atomic_json_file` and the `_resolve_output_path` containment pattern from `ReportService` (`report_service.py:60-87`) so `--out` paths cannot escape the project workspace or overwrite symlinks.
- Markdown reports use `_safe_text` sanitization (`sanitize_evidence_text`) and include:
  - Explicit **Advisory Notice** (M5 static only; non-authoritative; never replaces M4 runtime verification).
  - Scan metadata (`root_label`, `files`, `truncated`, `snapshot_consistent`, `issues`).
  - Discovered Routes, Schemas, Symbols, and Import Dependencies.
  - Advisory Requirement-to-Code Traceability table + Unmapped Requirements list (if a spec was included).

---

## 9. Safety & Architectural Invariants

1. **Static Only:** Only `scan_project` + `ast.parse` via `analyze_codebase` / `analyze_codebase_with_traceability`; never `importlib` or execute candidate code.
2. **Bounded Outputs:** Bounded by `ScannerLimits` (`max_files`, `max_file_bytes`, `max_total_bytes`, `max_excerpt_chars`); CLI terminal listings should also cap verbose lists (with `--limit` / summary counts) to avoid flooding terminals.
3. **Zero Authority Escalation:** `CodeIntelService` and `cli/commands/code.py` never call M4 `oracle/`, never write `ModelApprovalRecord`, and never alter `ExpectedBehaviourSpec`.
4. **CLI Boundary Purity:** `src/featureguard/cli/commands/code.py` imports only `featureguard.services`, `featureguard.cli.*`, and stdlib.

---

## 10. Testing Strategy

1. **Unit Tests (`tests/unit/test_code_intel_service.py`, `tests/unit/test_cli_code.py`):**
   - `code inspect` on sample FastAPI/Flask projects (standalone and inside workspace), deterministic JSON, terminal output, and `--save-as` persistence + `--overwrite` protection.
   - `code trace` with mapped (`weak`/`moderate`/`strong`) and unmapped requirements, `--unmapped-only`.
   - `code evidence` for valid `route_id`/`symbol_id`/`schema_id` and missing ID error + recovery hint.
   - `code export` Markdown & JSON reports, workspace path-escape rejection, advisory disclaimers.
   - Error cases: missing `--source` directory, symlinked `--source`, non-Python/unsupported framework directory, malformed Python syntax (`SyntaxError` recorded in `issues` without crashing), missing `--spec`, permission error.
2. **Regression & Boundary Verification:**
   - `test_cli_delegates_to_services_without_direct_engine_imports` passes.
   - M4 Oracle integration tests remain untouched and passing.
   - `python -m ruff check src tests` (0 findings) and `pytest -W error::DeprecationWarning`.

---

## 11. Proposed Implementation Phases

- **M9.4A — Service & Serialization Foundation:** Implement `CodeIntelService`, `CodeIntelServiceResult`, and `serialize_code_analysis`/`deserialize_code_analysis` + unit tests (`test_code_intel_service.py`).
- **M9.4B — CLI Commands, Help, Guidance & Advisory Report Export:** Implement `cli/commands/code.py`, register `code` group in `parser.py` & `main.py`, add M9.3C.1 hints & M9.3C.3 `GuidanceStep`s, update `README.md`, add `test_cli_code.py`, and run Ruff + full pytest suite.

---

## 12. Risks & Unresolved Decisions

1. **Path containment on `--source`:** A candidate application's source directory typically lives *outside* the FeatureGuard project workspace (`--project-path`). `scan_project` already enforces containment *within* `source_root` and rejects symlinked roots; `CodeIntelService` should accept external candidate source paths safely while strictly confining `--out` report paths *inside* the workspace (when a workspace is used).
2. **Persisting `candidate_root_path` in `featureguard.json`?** Currently `ProjectConfig` does not store a default candidate source path; requiring explicit `--source <dir>` (or saved `--analysis <name>`) avoids implicit filesystem scanning surprises. Confirm whether `--source` should remain explicit-only in M9.4 (recommended).
3. **Standalone `code export` without workspace:** Recommend allowing `code export --source <dir> --out <file>` OR requiring a workspace (`reports/`). Using `write_atomic_json_value` for explicit `--out` (as in `bindings init`) or workspace `reports/` (as in `report export`) should be decided cleanly in M9.4B.

---

## 13. Explicit Scope Exclusions

- No changes to M5 scanning/AST/route/traceability algorithms (`src/featureguard/code_intel/` remains unchanged).
- No multi-language (JS/TS/Java/Go) parsing.
- No call-graph or runtime execution analysis.
- No automatic `ActionBinding` generation or approval from `RouteEvidence`.
- No M4 Oracle verdict modifications or LLM calls for code analysis.
