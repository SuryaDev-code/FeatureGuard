# FeatureGuard M11 — Intelligent Failure Diagnostics Architecture & Readiness Audit

**Repository:** `C:\Users\write\OneDrive\Downloads\MyWork\FeatureGuard`
**Branch:** `master`
**Baseline checkpoint:** `e9f5cdc9e6678db761c73109fa2d934dec7d6a6f`
**Package version:** `0.2.0rc1`
**Mode:** Architecture & planning only (no source code modified, no commits made).

---

## 1. Executive Summary

FeatureGuard M1–M10 provide deterministic HTTP execution (M2), grounded requirement specifications (M3), independent verification verdicts (M4), static & deep code intelligence (M5/M10), StateFlow modeling (M6), optional AI enrichment/explanation (M7), workspace/service/CLI productization (M8/M9), and secret-safe candidate configuration (M9.6).

**M11 — Intelligent Failure Diagnostics** bridges authoritative M4 runtime failures with M10 deep code intelligence to produce immutable, secret-safe, evidence-backed failure cases, deterministic fault localizations, ordered debugging workflows, and safe developer-controlled reproduction/comparison.

**Core Invariant:** M4 remains the **sole** verification verdict authority. M11 is strictly diagnostic and advisory.

---

## 2. Existing Architecture Assessment

### Components Inspected & Directly Reusable

| Layer | Module(s) | Reusable Contracts |
|---|---|---|
| M2 Runner | `src/featureguard/models.py`, `src/featureguard/runner/` | `VerificationRun`, `TestSequence`, `TestStep`, `StepObservation`, `ExecutionTrace`, URL/DNS/IP pinning (`pinning.py`), `SecretResolver` (`secrets.py`), variable substitution (`variables.py`) |
| M3 Requirements | `src/featureguard/requirements/models.py` | `ExpectedBehaviourSpec`, `AtomicRequirement`, `ProvenancedClaim`, `ProvenanceKind`, `RequirementStatus`, `AmbiguityFlag`, `SourceSpan`, `ClarificationRecord` |
| M4 Oracle | `src/featureguard/oracle/models.py` | `VerificationReport`, `RequirementVerificationResult`, `InvariantVerificationResult`, `AssertionResult`, `EvidenceCitation`, `OracleVerdictKind`, `ImplementationStatus` |
| M5/M10 Code Intel | `src/featureguard/code_intel/` | `CodebaseIndex`, `CallGraph`, `DataFlowGraph`, `ExecutionPathReport`, `EvidenceMappingReport`, `DeepCodeAnalysisResult`, `analyze_codebase_deep`, `render_deep_analysis_markdown` |
| M7 Explainer | `src/featureguard/explainer/` | `sanitize_evidence_text`, provider-neutral `LLMProvider` abstraction (optional read-only explanation) |
| M8 Workspace | `src/featureguard/project/models.py`, `storage.py`, `validation.py` | `ArtifactCategory` (`requirements`, `models`, `approvals`, `bindings`, `runs`, `reports`, `artifacts`), atomic JSON/text writers, path-traversal protection |
| M8/M9 Services | `src/featureguard/services/` | `RunRecord`, `VerificationService`, `ReportService`, `CodeIntelService`, `CandidateService` |

### Critical Architectural Gaps Discovered

1. **`RunRecord` does not persist raw `ExecutionTrace` / `StepObservation` or binding fingerprints:** `RunRecord` (`src/featureguard/services/models.py:61–82`) stores `workflow_id`, `project_id`, `status`, `spec_id`, `spec_hashes`, `candidate_id`, `candidate_version`, `approval_fingerprint`, `model_approval_verified`, `verification_report` (containing redacted `EvidenceCitation` summaries and `trace_sequence_ids`), `explanation_result`, `diagnostics`, `candidate_config_name`, and `candidate_config_fingerprint`. It does **not** persist full `ExecutionTrace` objects or the `ActionBinding` fingerprint used at run time.
   - *Design response:* M11.2 must treat missing historical `ExecutionTrace` / binding fingerprints as explicitly `unavailable` (never fabricated). An optional, additive, redacted trace-summary field may be considered later without breaking existing persisted `RunRecord` JSON.
2. **Existing workspace validation enforces `REQUIRED_PROJECT_DIRS`:** `ArtifactCategory` (`src/featureguard/project/models.py:39–51`) defines 7 fixed directories.
   - *Design response:* Store `FailureCase` and `DiagnosticReport` artifacts under `ArtifactCategory.ARTIFACTS` (namespaced with `diag_*` / `fc_*` or a subdirectory helper inside `artifacts/`) to preserve backward compatibility with existing project workspaces.
3. **`docs/reports/` is ignored by `.gitignore`:** User-facing exported diagnostic reports written to project `reports/` work as expected, while repository docs should live under `docs/architecture/`.

---

## 3. Proposed Component Architecture

Create a new isolated package `src/featureguard/diagnostics/`:

```text
src/featureguard/diagnostics/
  ├── __init__.py
  ├── config.py          # DiagnosticLimits (bounded traversal, candidates, steps, artifacts)
  ├── models.py          # FailureCase, FaultLocationCandidate, DiagnosticStep, DiagnosticReport, ComparisonReport
  ├── capture.py         # M11.2: Capture secret-safe FailureCase from RunRecord / VerificationReport
  ├── localizer.py       # M11.3: Deterministic fault localization using M10 graphs + M4 citations
  ├── workflow.py        # M11.4: Evidence-backed ordered debugging workflow generator
  ├── reproducer.py      # M11.5: Safe reproduction & before/after M4 comparison
  └── renderer.py        # Versioned JSON & sanitized Markdown rendering
```

Service layer addition:
- `src/featureguard/services/diagnostics_service.py` — thin orchestrator delegating to `diagnostics/`, `VerificationService`, and `CodeIntelService`.

CLI addition (M11.6):
- `src/featureguard/cli/commands/diagnose.py` — thin presentation layer calling `DiagnosticsService`.

---

## 4. Data Models and Relationships

All models are frozen, immutable dataclasses with explicit `schema_version = "1.0"` and canonical SHA-256 fingerprints excluding absolute machine paths and timestamps where appropriate:

1. **`FailureCase`**: `failure_case_id`, `schema_version`, `run_workflow_id`, `project_id`, `candidate_config_name`, `candidate_config_fingerprint`, `spec_id`, `spec_hashes`, `binding_fingerprint` (`str | None`), `approval_fingerprint`, `failed_requirement_ids`, `inconclusive_requirement_ids`, `assertion_citations` (bounded redacted `EvidenceCitation` references), `trace_sequence_ids`, `trace_available: bool`, `missing_artifacts: tuple[str, ...]`, `captured_at`, `case_sha256`.
2. **`FaultEvidenceTier` (`StrEnum`)**:
   - `DIRECT_RUNTIME_FAILURE` (from M4 `AssertionResult` + `EvidenceCitation`)
   - `STRUCTURALLY_SUPPORTED` (from M10.3–M10.6 graph evidence)
   - `PLAUSIBLE_HYPOTHESIS` (inferred candidate location with explicit rationale)
   - `UNRESOLVED_UNKNOWN` (dynamic call, missing trace, truncated upstream graph)
3. **`FaultLocationCandidate`**: `candidate_id`, `rank`, `tier`, `symbol_id`, `module_name`, `relative_path`, `location`, `reasons: tuple[str, ...]`, `supporting_ids: tuple[str, ...]`, `uncertainty_reason`. **No arbitrary confidence percentages.**
4. **`DiagnosticStep`**: `step_index`, `action`, `reason`, `mandatory: bool`, `evidence_refs`, `location`, `expected_observation`, `is_hypothesis: bool`.
5. **`DiagnosticReport`**: `diagnostic_id`, `schema_version`, `failure_case`, `ranked_locations`, `workflow_steps`, `deep_analysis_sha256`, `diagnostics`, `is_complete`, `truncated`, `report_sha256`.
6. **`FailureComparisonReport`**: `original_run_id`, `new_run_id`, `requirement_deltas` (mapping M4 verdict/status before → after without overriding either), `resolved_requirement_ids`, `persistent_failure_ids`, `regressed_requirement_ids`, `inconclusive_ids`, `fingerprint_changes`.

---

## 5. End-to-End Diagnostic Workflow

1. Developer runs `featureguard verify ...` (M4 produces authoritative `VerificationReport` inside `RunRecord`).
2. M11.2 captures a secret-safe `FailureCase` referencing failed/inconclusive M4 assertions and `RunRecord` fingerprints.
3. M11.3 correlates `FailureCase` with `DeepCodeAnalysisResult` (M10.2–M10.6) to emit deterministically ranked `FaultLocationCandidate`s.
4. M11.4 converts confirmed observations + structural evidence + gaps into an ordered `DiagnosticStep` checklist.
5. Developer inspects code and makes a manual fix (FeatureGuard never edits candidate source).
6. M11.5 optionally replays the approved verification workflow via existing M2 + M9.6 secret resolution after staleness checks, lets M4 evaluate the new run independently, and produces `FailureComparisonReport`.

---

## 6. Fault-Localization Strategy

Deterministic, explainable ranking rules (higher structural specificity first, tie-broken by `(relative_path, line_start, symbol_id)`):
1. Direct M4 assertion citation / failed HTTP status / missing JSON field linked to matching route handler.
2. M10.6 `EvidenceGap` matches (e.g. `MISSING_STATE_MUTATION`, `MISSING_VALIDATION`, `DYNAMIC_CALL_UNCERTAINTY`).
3. M10.4 `STATE_READ` where requirement implies mutation (e.g. `delete_student` membership check vs `pop`).
4. M10.5 `ExecutionPath` nodes with `RAISE` / `EARLY_RETURN` matching observed error status.
5. Downstream M10.3 `CallGraph` callees within bounded depth (`max_localization_depth=2`).

Every candidate explicitly records why it was ranked and whether it is runtime-observed, structurally supported, a hypothesis, or unresolved.

---

## 7. Diagnostic Workflow Generation

Generates an evidence-backed, ordered sequence of steps per failed/inconclusive requirement:
1. Review requirement & expected outcome (M3 provenance).
2. Inspect observed M4 assertion failure & redacted `EvidenceCitation`.
3. Open highest-ranked route/handler location (`file:line`).
4. Follow resolved call-graph callees (e.g. handler → store method).
5. Inspect correlated state reads/mutations and validation/branch conditions.
6. Note unresolved dynamic calls or missing historical artifacts.
7. Compare expected vs observed behaviour.
8. (Optional) Apply developer-controlled fix.
9. Re-run approved verification workflow and compare via M4.

---

## 8. Reproduction and Fix-Verification Design

- **Reuses existing M2 runner + `VerificationService`**; zero new unrestricted HTTP clients.
- **No automatic candidate app launch or source edits.**
- **Explicit user approval** required before replaying potentially mutating/destructive HTTP sequences.
- **Staleness checks:** Compares `candidate_config_fingerprint`, `spec_hashes`, `approval_fingerprint`, and `binding_fingerprint` (when available); warns/blocks reproduction on mismatch unless explicitly re-approved.
- **Secret safety:** Re-resolves `SecretReference`s exclusively via M9.6 `SecretResolver`; never persists resolved secrets.
- **Independent M4 comparison:** Both original and rerun verdicts come strictly from M4; M11 only reports transitions (`FAIL -> PASS`, `FAIL -> FAIL`, `PASS -> FAIL`, etc.).

---

## 9. AI Integration Boundaries

Optional, disabled by default, provider-neutral (reuses M7 `LLMProvider` + Ollama + `sanitize_evidence_text`):
- **Allowed:** Plain-language summaries of already-computed `DiagnosticReport`, readable phrasing of ranked evidence and debugging steps.
- **Prohibited:** Inventing runtime observations, fabricating file/line citations, overriding M4 verdicts, declaring requirements `IMPLEMENTED`, modifying source code, executing generated code, or presenting hypotheses as confirmed root causes.

---

## 10. Security and Privacy Model

- **Secret leakage:** Capture only redacted `EvidenceCitation`s and `SecretReference` names—never resolved tokens, `Authorization` headers, cookies, or raw unredacted request/response bodies.
- **Path & workspace safety:** Reuse `project/storage.py` atomic writers, namespace validation, and symlink/junction rejection.
- **Prompt injection defense:** Sanitize source comments/excerpts via `sanitize_evidence_text` before any optional AI rendering.
- **Resource bounds (`DiagnosticLimits`):** `max_failure_cases=100`, `max_candidates_per_req=16`, `max_workflow_steps=20`, `max_localization_depth=2`, `max_assertions_per_case=128`, `max_diagnostics=500`.

---

## 11. CLI Proposal

Following existing `featureguard` CLI conventions (thin commands delegating to `DiagnosticsService`, supporting `--json`, `--project-path`, `--out`, `--format`, `--overwrite`):

```text
featureguard diagnose run <run-id> [--source <dir>] [--save-as <name>] [--format json|markdown] [--out <path>]
featureguard diagnose show <diagnostic-id> [--json]
featureguard diagnose list [--json]
featureguard diagnose reproduce <diagnostic-id> --target-url <url> [--approve-replay]
featureguard diagnose compare <original-run-id> <new-run-id> [--json] [--format markdown --out <path>]
```

---

## 12. Milestone Breakdown

| Milestone | Scope | Primary Files | Key Tests |
|---|---|---|---|
| **M11.1** | Architecture & readiness audit (this doc) | `docs/architecture/m11_intelligent_failure_diagnostics_architecture.md` | N/A (design only) |
| **M11.2** | `FailureCase` model, `DiagnosticLimits`, capture from `RunRecord` | `diagnostics/config.py`, `diagnostics/models.py`, `diagnostics/capture.py` | Unit tests: redaction, missing trace/binding handling, determinism |
| **M11.3** | Deterministic fault localizer using M10 graphs + M4 citations | `diagnostics/localizer.py` | Unit + M9.5 imperfect `delete_student` localization test |
| **M11.4** | Evidence-backed debugging workflow generator + JSON/Markdown renderer | `diagnostics/workflow.py`, `diagnostics/renderer.py` | Unit tests: step ordering, hypothesis vs observation separation |
| **M11.5** | Safe reproduction checks & M4 before/after comparison | `diagnostics/reproducer.py` | Integration tests: staleness rejection, secret re-resolution, M4 comparison |
| **M11.6** | `DiagnosticsService`, `featureguard diagnose` CLI, optional M7 summary, hardening | `services/diagnostics_service.py`, `cli/commands/diagnose.py`, `cli/parser.py`, `cli/main.py` | Full service/CLI tests + full regression + Ruff |

---

## 13. Testing Strategy

- Unit tests per module under `tests/unit/test_diagnostics_*.py`.
- Secret-redaction adversarial tests (canary secret must never appear in `FailureCase`, JSON, or Markdown).
- End-to-end M9.5 Student Management test: verify `intentionally_imperfect` `REQ-004` failure localizes `ImperfectStudentStore.delete_student` (read-only membership check vs missing mutation) and `complete` rerun compares `FAIL -> PASS` via M4.
- Full regression suite: `python -W error::DeprecationWarning -m pytest -q` and `ruff check src tests examples`.

---

## 14. Acceptance Criteria

- M4 verdict semantics unchanged and never overridden.
- Zero plaintext secrets or unredacted headers persisted in diagnostic artifacts.
- Deterministic, root-independent fingerprints for `FailureCase` and `DiagnosticReport`.
- Incomplete/missing historical artifacts explicitly marked `unavailable` / `is_complete=False`.
- All new CLI commands support `--json` and preserve existing CLI contracts.

---

## 15. Risks and Unresolved Decisions

1. **Historical `ExecutionTrace` persistence:** Decide in M11.2 whether to keep `RunRecord` unchanged (using `EvidenceCitation` summaries only) or add an optional, bounded, redacted `trace_summary` field for future runs.
2. **Binding fingerprint capture:** Decide whether `VerificationService.run_verification` should record a `binding_fingerprint` on `RunRecord` for M11.5 staleness checks.
3. **Destructive replay policy:** Confirm explicit `--approve-replay` flag semantics for `POST`/`PUT`/`PATCH`/`DELETE` reproduction runs.

---

## 16. Explicit Non-Goals

- No autonomous code patching or auto-editing of candidate source code.
- No automatic candidate application launching or process management.
- No replacement of M4 oracle evaluation or M2 HTTP execution.
- No mandatory LLM dependency or probabilistic root-cause scoring.
- No release version bump or licensing decision in M11.1.
