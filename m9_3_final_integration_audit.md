# FeatureGuard — M9.3 Final Integration Audit

**Date:** 2026-12-14  
**Scope:** Integration, Security, Compatibility & Release-Readiness Audit of M9.3A, M9.3B, and M9.3C (M9.3C.1–M9.3C.4)  
**Mode:** Audit Only (No source, test, `README.md`, `pyproject.toml`, or workflow modifications)

---

## 1. Executive Summary

M9.3 (M9.3A Configuration/Version, M9.3B Template Generation, M9.3C.1 Error Hints, M9.3C.2 CLI Help, M9.3C.3 Contextual Guidance, M9.3C.4 Verdict Explanations) is **internally consistent, architecturally sound, and regression-tested**.

- **All 5 end-to-end CLI workflows** passed in isolated temporary workspaces without live network calls.
- **Full regression suite:** `345 passed, 2 skipped, 14 warnings` (pre-existing `PytestCollectionWarning` on `TestSequence`/`TestStep`), `175 subtests passed`, `0 failures`, `0 DeprecationWarnings`.
- **Architecture & Security:** Zero direct engine imports in `src/featureguard/cli/`, zero M4 Oracle modifications, and human-approval / ActionBinding safeguards remain strictly fail-closed.
- **Remaining non-blocking items:** Ruff is not installed in the local `.venv` or declared in a `dev` optional-dependency extra in `pyproject.toml` (P2 tooling gap).

---

## 2. Architecture Audit

- **Service Delegation & Boundary Purity:** `tests/unit/test_cli.py::test_cli_delegates_to_services_without_direct_engine_imports` passed. `src/featureguard/cli/` imports only `featureguard.services`, `featureguard.llm.base`, stdlib, and `featureguard.cli.*`.
- **Verdict Explanation Placement:** `src/featureguard/services/verdict_explainer.py` (`explain_requirement_result`, `explain_verification_report`, `VERDICT_DEFINITIONS`) sits in the service layer, allowing `verify.py`, `runs.py`, and `ReportService` to share a single deterministic implementation without introducing `oracle` imports into `cli/`.
- **Presentation Separation:** `OutputWriter` (`src/featureguard/cli/output.py`) enforces separation between human-readable terminal formatting (`heading`, `status_line`, `field`, `error(..., hint=...)`, `emit_guidance`, `emit_verdict_summary`) and `--json` stdout (`emit_json`), sanitizing control characters and never mixing human prose into JSON.
- **Error vs Guidance Separation:** `CLIError.hint` + `_map_service_error` (`main.py`) handle failure recovery; `GuidanceStep` (`cli/guidance.py`) handles post-success/post-run state-aware recommendations. No circular dependencies or state mutations exist.

---

## 3. JSON Contract Compatibility Findings

Audited JSON responses across M9.3A–M9.3C.4:
- **M9.3A:** `config show`, `config init`, `config validate` emit deterministic, secret-safe JSON (sensitive keys redacted via `_redact_effective_values`).
- **M9.3B:** `bindings init`, `model approve --export-template`, `requirements review --export-template` emit valid JSON; `requirements review --export-template` with 0 open ambiguities emits `{"status": "no_pending_ambiguities", ...}` without creating an empty file.
- **M9.3C.1:** `_emit_cli_error` preserves `"error"` and `"exit_code"` (`0..4`) and adds `"hint"` strictly as an additive key only when non-empty. Unexpected `Exception` returns `{"error": "Unexpected error (<TypeName>).", "exit_code": 1}` with no `"hint"` and no leaked secrets.
- **M9.3C.3:** `init`, `requirements analyze`, `requirements review`, `model generate`, `model approve`, `bindings init`, `bindings import`, and `verify` append additive `"next_steps"` arrays while preserving all existing keys. (`bindings import` also adds `"approved_count"`, `"pending_count"`, `"rejected_count"`.)
- **M9.3C.4:** `verify --json`, `runs show --json`, and `report export --format json` append additive `"verdict_summary"` without altering `"overall_verdict"`, `"requirement_results"`, or `"run_record"`.

---

## 4. Model Approval Integrity Findings

Inspected `src/featureguard/stateflow/enrichment.py` (`create_approval_record`, `diagnose_approval_record`), `src/featureguard/services/model_service.py` (`approve_candidate`, `assess_candidate_elements`, `_extract_decision_lookup`, `export_assessment_template`), and `src/featureguard/cli/commands/model.py` (`handle_model_approve`):

- **`bool(approval_res.verification.is_valid)` Verification:**
  - `ModelReviewService.approve_candidate` calls `create_approval_record(..., approved=True, ...)` (`enrichment.py:1116`), which:
    1. Rejects `approved is not True` (`enrichment.py:1137`).
    2. Requires `result.model`, `result.validation.is_valid`, and `lifecycle_state in {VALIDATED, AWAITING_REVIEW}` (`enrichment.py:1148-1156`).
    3. Reconciles assessments (`reconcile_element_assessments`) and **raises `StateFlowEnrichmentError`** if **any** element is not `SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED` (`enrichment.py:1163-1173`). Any `UNRESOLVED` or `UNSUPPORTED` (`"reject"`) decision fails closed (`ServiceApprovalError` -> `ExitCode.INVALID_USAGE`).
    4. Sets `review_status=CandidateLifecycleState.APPROVED` (`enrichment.py:1211`) and computes SHA-256 `approval_fingerprint` over `canonical_model_sha256`, `support_assessments_sha256`, `spec_id`, text hashes, `candidate_id`, `candidate_version`, and `limits_fingerprint`.
  - Immediately afterward, `approve_candidate` runs `diagnose_approval_record` (`enrichment.py:1218`), which re-verifies `review_status is APPROVED`, `candidate_id`, `candidate_version`, `parent_candidate_id`, schema/validator/canonicalization versions, spec hashes, and `approval_fingerprint`.
  - Therefore, `bool(approval_res.verification.is_valid)` accurately establishes complete, fingerprint-bound candidate approval.
- **Template Export & Stale Rejection:**
  - `export_assessment_template` (`model_service.py`) is strictly read-only, initializes all entries to `"unresolved"`, and never creates an approval artifact or mutates candidate state.
  - `_extract_decision_lookup` (`model_service.py`) rejects mismatched `candidate_id` or `candidate_version` with `ServiceApprovalError`.

---

## 5. ActionBinding Security Findings

Inspected `ModelReviewService.export_bindings_template` (`model_service.py`), `compile_scenario` (`src/featureguard/stateflow/compiler.py:452-470`), and `handle_bindings_import` (`bindings.py`):

- `bindings init` generates `ActionBinding` objects with `origin=BindingOrigin.USER_EXPLICIT`, `approval_status=BindingApprovalStatus.PENDING_APPROVAL`, and `path_template=f"/TODO/{transition.transition_id}"`.
- `bindings import` deserializes via `deserialize_action_bindings` without upgrading `approval_status`, and `handle_bindings_import` emits `[ATTENTION]` guidance when `pending_count > 0` or `[BLOCKED]` when `rejected_count > 0`.
- `compile_scenario` (`compiler.py:452`) enforces `if binding.approval_status is not BindingApprovalStatus.APPROVED:` and returns `ExecutionCompilationStatus.BLOCKED_UNAPPROVED_BINDING` (`UNAPPROVED_ACTION_BINDING`).
- `/TODO/<transition_id>` placeholders cannot become executable without explicit editing and `approval_status="approved"`.

---

## 6. M4 Verdict Integrity Findings

Inspected `src/featureguard/services/verdict_explainer.py`, `verify.py`, `runs.py`, and `report_service.py`:

- Zero modifications to `src/featureguard/oracle/`.
- `explain_requirement_result` and `explain_verification_report` read only recorded `VerificationReport` and `RunRecord` fields (`AssertionResult`, `EvidenceCitation`, `unmapped_authoritative_claims`, `diagnostics`).
- `UNVERIFIED` explicitly states `"UNVERIFIED does NOT mean MISSING"`.
- `MISSING` explicitly states it is derived from observed runtime HTTP responses, not static code absence.
- `IMPLEMENTED` explicitly disclaims universal correctness outside tested scenarios.
- Historical `runs show` and `report export` never rerun verification and honestly report when `verification_report is None`.

---

## 7. Workflow Integration Results

Executed all 5 end-to-end CLI workflows via isolated temporary workspace (`audit_workflows.py`, deterministic fake provider, zero network calls):

1. **Workflow 1 (`--version`, `init`, `doctor`, `config show`, `project info`):** `PASS` (`WORKFLOW_1_OK`)
2. **Workflow 2 (`requirements analyze` -> `list` -> `show` -> `review --export-template` -> `review --answer-file`):** `PASS` (`WORKFLOW_2_OK`)
3. **Workflow 3 (`model generate --ai` -> `inspect` -> `approve --export-template` -> `approve --assessments-file --reviewer`):** `PASS` (`WORKFLOW_3_OK`)
4. **Workflow 4 (`bindings init` -> `/TODO/` check -> `bindings import` pending -> edit & re-import approved):** `PASS` (`WORKFLOW_4_OK`)
5. **Workflow 5 (`verify --no-target` terminal & `--json` -> `runs show` -> `report export` Markdown & JSON):** `PASS` (`WORKFLOW_5_OK`)

---

## 8. Test Results

- **Packaging & Architecture Boundary (`test_packaging.py` + `test_cli_delegates_to_services_without_direct_engine_imports`):**
  - `C:\Users\write\AppData\Local\FeatureGuard\.venv\Scripts\python.exe -W error::DeprecationWarning -m pytest tests/unit/test_packaging.py tests/unit/test_cli.py -k "packaging or version or delegates_to_services" -v`
  - Result: **3 passed, 6 deselected in 0.44s**.
- **Full Pytest Suite:**
  - `C:\Users\write\AppData\Local\FeatureGuard\.venv\Scripts\python.exe -W error::DeprecationWarning -m pytest -q`
  - Result: **345 passed, 2 skipped, 14 warnings** (pre-existing `PytestCollectionWarning` on `TestSequence` and `TestStep`), **175 subtests passed in 43.07s**, **0 failures**, **0 DeprecationWarnings**.
- **Ruff:** Not installed in `.venv` or on `PATH` (cannot run locally without modifying dependencies).
- **`git diff --check`:** Exited with code `0` (clean).

---

## 9. Ruff Tooling Recommendation

- **Current state:** `pyproject.toml` defines `[tool.ruff]` (`E4, E7, E9, F, B`), `.github/workflows/ci.yml` installs `ruff` separately in the `lint` job, and `CONTRIBUTING.md` documents `ruff check src tests`, but `pyproject.toml` only declares `test = ["httpx2>=2.18.1", "pytest>=8.0"]`.
- **Proposed change (in a dedicated tooling commit/PR, keeping Ruff out of runtime `dependencies`):**
  1. Add `dev = ["httpx2>=2.18.1", "pytest>=8.0", "ruff>=0.8"]` under `[project.optional-dependencies]` in `pyproject.toml`.
  2. Update `.github/workflows/ci.yml` `lint` job to run `python -m pip install -e ".[dev]"` (or `pip install "ruff>=0.8"`) and `python -m ruff check src tests`.
  3. Update `CONTRIBUTING.md` to document `.\.venv\Scripts\python.exe -m pip install -e ".[dev]"` and `.\.venv\Scripts\python.exe -m ruff check src tests`.

---

## 10. Documentation & Packaging Findings

- `README.md` Quick-Start, CLI Reference (`--version`, `config`, `bindings init`, template flags), Human Approval Workflow, Contextual Guidance note, and Verification Verdicts (M4 Authority) are synchronized with `parser.py` and actual CLI behavior.
- Packaging metadata tests (`test_all_expected_packages_importable`, `test_version_matches_pyproject_and_no_license_declared`) pass.

---

## 11. Prioritized Issue List

- **P0 (Critical):** None.
- **P1 (Important):** None.
- **P2 (Non-blocking):**
  1. **Ruff local dev availability:** `ruff` is not declared in a `[project.optional-dependencies]` `dev` extra in `pyproject.toml`, so local developers following `CONTRIBUTING.md` (`pip install -e ".[test]"`) cannot run `ruff check src tests` without manually installing `ruff`.
  2. **Pre-existing `PytestCollectionWarning`:** 14 warnings remain from `TestSequence` and `TestStep` dataclasses in `src/featureguard/models.py` (pre-existing M2 domain names; non-breaking).

---

## 12. Release-Readiness Assessment

**READY FOR M9.4.** All M9.3A, M9.3B, and M9.3C deliverables work together end-to-end, preserve M3/M4/M5/M6/M7 authority and approval boundaries, maintain JSON and exit-code compatibility, and pass the full 345-test regression suite with zero DeprecationWarnings.

---

## 13. Recommended Actions Before M9.4

1. Apply the P2 Ruff `dev` extra tooling update in `pyproject.toml`, `.github/workflows/ci.yml`, and `CONTRIBUTING.md`, then run `ruff check src tests` across all new M9.3 files (`cli/guidance.py`, `services/verdict_explainer.py`, updated handlers, and new unit tests) to confirm 0 lint findings.
2. Create a clean Git checkpoint for M9.3 when authorized by the project owner.
