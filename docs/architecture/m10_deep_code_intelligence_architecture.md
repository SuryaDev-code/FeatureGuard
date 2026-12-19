# FeatureGuard M10 — Deep Code Intelligence Architecture & Implementation Plan

**Version:** `0.2.0rc1`
**Git Baseline:** Branch `master`, HEAD `c00e64f898f3b0f5ef8cb1b8a006ab74617d491b`
**Status:** M10.1 Architecture & Capability Audit (Design Only)

---

## 1. Current Capability Assessment

FeatureGuard's existing M5 (`src/featureguard/code_intel/`) and M9.4 (`CodeIntelService` + `featureguard code`) subsystem provides a bounded, deterministic, AST-only Python scanner:

| Capability | Current Status | Implementation Source |
|---|---|---|
| Bounded filesystem & symlink/junction-safe Python scanning | **Implemented** | `code_intel/scanner.py` (`ScannerLimits`: 500 files, 256 KiB/file, 8 MiB total, depth 12) |
| Top-level `MODULE`, `CLASS`, `FUNCTION`/`ASYNC_FUNCTION`, `METHOD`/`ASYNC_METHOD` symbols | **Implemented** | `code_intel/ast_extractor.py` (`SymbolEvidence`) |
| Pydantic / BaseModel schema & field extraction | **Implemented** | `code_intel/ast_extractor.py` (`SchemaEvidence`, `FieldRequiredness`) |
| Module import dependency edges | **Implemented** | `code_intel/ast_extractor.py` (`DependencyEdge`, `DependencyKind.IMPORT`) |
| Top-level FastAPI & Flask route recognition + single-hop `include_router` / `register_blueprint` | **Implemented (top-level only)** | `code_intel/framework_routes.py` (`RouteEvidence`) |
| Nested functions & `create_app()` factory-scoped routes | **Unsupported** | `framework_routes.py` iterates only `mod.tree.body`; yields `routes=0` on M9.5 examples |
| Cross-module call graph (function/method/`Depends` resolution) | **Unsupported** | Not implemented |
| Data-flow & repository mutation tracing | **Unsupported** | Not implemented |
| Control-flow / execution-path & branch analysis | **Unsupported** | Not implemented |
| Deep structural requirement-to-code evidence mapping | **Partially implemented (lexical only)** | `code_intel/traceability.py` (`TraceabilityLink` via token overlap) |

---

## 2. Identified Architectural Gaps

1. **Factory & Closure Blindness:** `extract_framework_routes` only inspects `mod.tree.body` and module-level receiver bindings, missing `create_app()` factories (such as both M9.5 Student Management apps) and nested helper functions.
2. **No Call Graph or Dependency Injection Graph:** AST extraction records symbol headers and imports, not function bodies (`ast.Call`, `Depends(...)`, `self.store.*` method calls, or class instantiation).
3. **No Data-Flow or State-Mutation Visibility:** Static analysis cannot see that `create_student` passes `StudentCreateRequest` into `store.create_student`, nor contrast `self._students.pop(...)` (complete) against `return student_id in self._students` (imperfect).
4. **No Control-Flow / Branch / Exception Awareness:** Cannot distinguish a route that raises `HTTPException(422)` / `HTTPException(409)` on validation/conflict from one that unconditionally returns `201`/`204`.
5. **Lexical-Only Traceability:** `suggest_traceability` matches tokenized requirement words against symbol/route names and schemas, unable to verify whether a required condition (e.g., duplicate email rejection or post-delete removal) has structural code support.

---

## 3. Proposed Architecture & Component Boundaries

```text
CLI (`featureguard code ...`)
  ↓
`CodeIntelService` (`src/featureguard/services/code_intel_service.py`)
  ↓
M10 Deep Code Intelligence (`src/featureguard/code_intel/`)
  ├── `scanner.py` (existing M5 bounded snapshot scanner)
  ├── `index.py` (M10.2: CodebaseIndex — modules, classes, nested/factory symbols, routes, schemas, imports)
  ├── `call_graph.py` (M10.3: Cross-module CallGraph + DI/factory resolution)
  ├── `data_flow.py` (M10.4: Bounded intra/inter-procedural DataFlowGraph)
  ├── `exec_paths.py` (M10.5: Bounded ExecutionPath & branch/exception summaries)
  ├── `evidence_mapper.py` (M10.6: Requirement-to-Code Evidence Mapping)
  └── `pipeline.py` (existing `analyze_codebase` preserved + `analyze_codebase_deep`)
```

**Preserved Contracts:**
- Existing `CodeEvidence`, `CodeAnalysisResult`, `analyze_codebase`, and `analyze_codebase_with_traceability` remain 100% backward-compatible.
- M5/M10 remains strictly **advisory** (`EvidenceOrigin`, explicit confidence, never sets `ImplementationStatus.IMPLEMENTED`).
- M4 Oracle remains the sole authority for runtime verification verdicts.

---

## 4. Proposed Domain Models & Interfaces

All models are frozen dataclasses with explicit `CodeLocation` provenance and `EvidenceOrigin` / resolution status:

- `ResolutionConfidence` (`StrEnum`): `CONFIRMED_OBSERVED`, `INFERRED_STRUCTURAL`, `UNRESOLVED_DYNAMIC`
- `EvidenceTier` (`StrEnum`):
  1. `RELEVANT_LOCATION_FOUND`
  2. `PLAUSIBLE_PATH_IDENTIFIED`
  3. `CONDITION_STRUCTURALLY_REPRESENTED`
  4. `RUNTIME_CONFIRMED` (populated only by linking M4 `VerificationReport` observations, never by static analysis alone)
- `CodebaseIndex`: `root_label`, `files`, `symbols` (including nested/factory scopes), `routes`, `schemas`, `imports`, `exports`, `issues`, `index_sha256`, `schema_version="1.0"`.
- `CallGraphEdge`: `caller_symbol_id`, `callee_symbol_id | None`, `callee_expr`, `call_kind` (`direct`, `method`, `imported`, `constructor`, `dependency_injection`, `framework_route`), `confidence`, `location`.
- `DataFlowEdge`: `source_node`, `sink_node`, `flow_kind` (`param_to_arg`, `schema_to_store`, `return_value`, `mutation`, `validation_check`), `symbol_id`, `location`, `confidence`.
- `ExecutionPathSummary`: `entry_symbol_id`, `route_id | None`, `branches` (`BranchCondition`), `raises` (`ExceptionSite`), `state_mutations`, `early_returns`, `bounded_paths`, `truncated: bool`.
- `RequirementEvidenceAssessment`: `requirement_id`, `highest_static_tier` (capped below `RUNTIME_CONFIRMED`), `matched_routes`, `call_chains`, `structural_conditions`, `missing_signals`, `confidence`, `advisory: Literal[True] = True`.

---

## 5. Codebase Indexing Design (M10.2)

- Extend AST traversal in a dedicated indexer (`index.py`) with bounded recursion (`ScannerLimits.max_ast_depth`, `max_ast_nodes`) to index:
  - Nested functions and closures (qualified names like `app.main.create_app.<locals>.create_student` or `app.main.create_app.create_student`).
  - Factory-scoped FastAPI/Flask receiver bindings (`app = FastAPI()` inside `create_app()`), `Depends(require_auth)` parameter metadata, and `@validator` / `Field(...)` constraints on Pydantic schemas.
  - Module `__all__` exports and relative/absolute import symbol tables (`module -> alias -> target`).
- Deterministic ordering by `(relative_path, line_start, char_col_start)` and canonical SHA-256 index digest.

---

## 6. Cross-Module Call Graph Design (M10.3)

- Resolve `ast.Call` nodes within each indexed function/method body:
  - **Direct / imported calls:** Resolve via local scope + module import symbol table (`CONFIRMED_OBSERVED`).
  - **Constructor & method calls:** Track `var = ClassName(...)` and typed parameters (`store: InMemoryStudentStore`, `payload: StudentCreateRequest`) within the function scope to resolve `var.method(...)` (`INFERRED_STRUCTURAL` when type-hinted or locally instantiated).
  - **FastAPI `Depends(fn)`:** Record `dependency_injection` edges from route handlers to dependency callables (e.g., `create_student -> require_auth -> store.verify_token`).
  - **Dynamic / unresolved calls:** `getattr(...)`, callbacks, runtime-constructed callables, and unannotated `Any` receivers are explicitly recorded as `UNRESOLVED_DYNAMIC` (never guessed).

---

## 7. Data-Flow Analysis Design (M10.4)

- Bounded intra-procedural + 1-to-N hop inter-procedural summary propagation (capped by `max_graph_depth`):
  - Track how request schemas (`payload: StudentCreateRequest`) and path/query params (`student_id: str`) flow into service/store calls (`store.create_student(payload.name, payload.email, payload.age)`).
  - Identify validation sites (Pydantic `EmailStr`, `Field(min_length=..., ge=...)`, explicit `if ...: raise HTTPException(...)`) and collection/state mutations (`dict.__setitem__`, `.pop(...)`, `del ...`, vs read-only `in` checks).
  - Taint-style source-to-sink tagging is kept structural and non-authoritative (not a full security SAST engine).

---

## 8. Execution-Path Analysis Design (M10.5)

- Build a lightweight intra-procedural CFG / AST path summary per entry point (route handler / service function), bounded by `max_paths_per_entry` and `max_call_depth`:
  - Record conditional guards (`if not deleted: raise HTTPException(404)`), early returns, exception raises (`HTTPException` status codes), and state-mutating calls along each path.
  - Clearly label paths as static possibilities (`EvidenceOrigin.INFERRED_RELATIONSHIP`), distinct from M2 runtime `ExecutionTrace` observations.

---

## 9. Requirement-to-Code Evidence Mapping (M10.6)

- Map each `AtomicRequirement` (action, expected outcomes, constraints, invariants) to structured static evidence:
  - Example: *"A student cannot be registered twice using the same email address."*
    - **Tier 1 (`RELEVANT_LOCATION_FOUND`):** `POST /students` route and handler located.
    - **Tier 2 (`PLAUSIBLE_PATH_IDENTIFIED`):** Call chain `create_student -> store.create_student` identified.
    - **Tier 3 (`CONDITION_STRUCTURALLY_REPRESENTED`):** Email-uniqueness lookup + `409` conflict exception branch structurally present (or absent if missing).
    - **Tier 4 (`RUNTIME_CONFIRMED`):** Populated only when cross-referenced with M4 `VerificationReport` (`ImplementationStatus.IMPLEMENTED`); never claimed by static analysis.

---

## 10. Integration with M4, M5, M6, M8, and M9

- **M4 (Oracle):** Never altered. Deep Code Intelligence may cross-reference M4 `VerificationReport`s in read-only advisory summaries, never override M4 verdicts.
- **M5 (Code Intel):** Existing `CodeEvidence` and `TraceabilityLink` APIs remain intact; M10 enriches `CodeIntelService` and adds versioned serialization in `services/serialization.py`.
- **M6 (StateFlow):** Deep index routes/schemas can optionally assist human-reviewed `ActionBinding` templates (`bindings init`) without bypassing `PENDING_APPROVAL`.
- **M8/M9 (Services & CLI):** `CodeIntelService` exposes `analyze_deep(...)` / `summarize_deep_evidence(...)`; CLI adds `featureguard code deep-inspect` / `paths` (delegating through `CodeIntelService`, zero direct engine imports in `cli/`).

---

## 11. Benchmark Against M9.5 Student Management Examples

Evaluating `examples/student_management/complete/app` vs `intentionally_imperfect/app`:

| Aspect | M5 Current | M10 Target Capability |
|---|---|---|
| Factory routes (`create_app()`) | `routes=0` | Discovers all 7 routes (`complete`) / 7 routes (`imperfect`) + `Depends(require_auth)` |
| `REQ-002` validation | Sees 7 `SchemaEvidence`s only | Contrasts `complete` (`EmailStr`, `Field(ge=16)`, `min_length=1`) vs `imperfect` (`str`, `int` unconstrained) |
| `REQ-003` delete defect | Sees `delete_student` symbol only | `complete`: `store.delete_student` mutates `self._students.pop(...)`; `imperfect`: `return student_id in self._students` has **no mutation** on `self._students` |
| `REQ-004` transcript PDF | Unmapped | No route or handler matching `transcript` / `pdf` in `imperfect` |

---

## 12. Performance & Scalability Considerations

- Enforce hard bounds in `ScannerLimits` / `DeepAnalysisLimits`: `max_files`, `max_ast_nodes`, `max_call_depth` (e.g., 6), `max_edges` (e.g., 2,000), `max_paths_per_entry` (e.g., 16).
- Deterministic sorting of all collections; truncated flags (`truncated=True`) whenever a bound is hit so analysis never hangs on large repositories.

---

## 13. Security & Adversarial Considerations

- **Zero code execution:** `ast.parse` only — no `importlib`, `eval`, `exec`, or candidate subprocesses.
- **Filesystem containment:** Reuse `scanner.py` symlink/junction/root-containment and SHA-256 snapshot consistency checks.
- **Adversarial code:** Deeply nested ASTs, cyclic call graphs, and dynamic `getattr`/`__import__` hit depth/cycle/unresolved guards safely without crashing or leaking host paths.

---

## 14. Testing Strategy

- **Unit tests** for each stage (`test_code_index.py`, `test_call_graph.py`, `test_data_flow.py`, `test_exec_paths.py`, `test_evidence_mapping.py`) covering factory routes, `Depends`, cycles, dynamic calls, and resource bounds.
- **Benchmark integration tests** running M10 against `examples/student_management/complete/app` and `intentionally_imperfect/app` to verify exact structural diffs without altering M4 verdicts.
- **Security & CLI boundary tests** verifying zero candidate execution, symlink rejection, and zero direct engine imports in `cli/`.

---

## 15. Known Limitations & M10 Milestone Breakdown

### Known Limitations
- Dynamic Python constructs (`getattr`, metaclasses, monkey-patching, runtime decorators, SQL strings) remain `UNRESOLVED_DYNAMIC`.
- Static structural representation (Tier 3) does not prove runtime correctness; only M4 runtime verification (Tier 4) establishes observed behaviour.

### Refined Milestone Sequence & Acceptance Criteria

| Milestone | Scope | Acceptance Criteria |
|---|---|---|
| **M10.1** | Architecture & capability audit (current) | `docs/architecture/m10_deep_code_intelligence_architecture.md` approved; zero code/test regressions. |
| **M10.2** | Deterministic codebase indexing | Indexes nested/factory functions, `create_app()` FastAPI/Flask routes, `Depends`, and Pydantic constraints; discovers all routes in M9.5 examples. |
| **M10.3** | Cross-module symbol & call graph | Builds `CallGraphEdge`s across modules with `CONFIRMED_OBSERVED`/`INFERRED_STRUCTURAL`/`UNRESOLVED_DYNAMIC` and cycle handling. |
| **M10.4** | Data-flow & mutation tracing | Traces schema/param flow from routes to store/repository methods and flags mutating vs non-mutating operations (`pop` vs `in`). |
| **M10.5** | Execution-path & control-flow analysis | Extracts bounded `ExecutionPathSummary` (branches, `HTTPException` statuses, early returns, mutations) per entry point. |
| **M10.6** | Requirement-to-code evidence mapping | Produces 4-tier `RequirementEvidenceAssessment`s with provenance; never promotes static findings to `IMPLEMENTED`. |
| **M10.7** | Service, CLI, reporting & benchmark integration | Integrates with `CodeIntelService`, `featureguard code`, Markdown/JSON export, and passes M9.5 benchmark + full regression suite. |
