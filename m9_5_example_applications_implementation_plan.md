# FeatureGuard M9.5 — Runnable Example Applications: Architecture & Implementation Plan

**Date:** 2026-12-18
**Git Baseline:** Branch `master`, HEAD `ec572152494cd0690136320201c5f56c7721e5ea`
**Mode:** Audit & Planning Only (No source, test, `README.md`, `pyproject.toml`, or dependency modifications)

---

## 1. Executive Summary

FeatureGuard has completed M1–M9.4, including deterministic HTTP execution (M2), grounded requirements (M3), independent verification (M4), advisory static Code Intelligence + CLI (M5/M9.4), StateFlow + human approval (M6/M7), and developer CLI/reporting (M8/M9.3). However, the repository currently has **no `examples/` directory** and no standalone runnable sample applications for new developers.

This plan defines two self-contained, dependency-light FastAPI example applications under `examples/student_management/`:
1. **`complete/`** — A clean Student Management REST API demonstrating end-to-end passing verification (`IMPLEMENTED`), static code inspection, traceability, and report export.
2. **`intentionally_imperfect/`** — A deliberately flawed counterpart containing requirement-traceable defects that demonstrate all four M4 `ImplementationStatus` outcomes (`IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `MISSING`, `UNVERIFIED`) and explicitly contrast **advisory M5 static code evidence** against **authoritative M4 runtime verdicts**.

Both examples reuse `fastapi`, `pydantic`, and `uvicorn` (already declared in `pyproject.toml` runtime dependencies) with zero new dependencies, zero M2/M4 modifications, and zero arbitrary candidate-code execution by FeatureGuard.

---

## 2. Existing Example & Verification Infrastructure Audit

Inspected repository structure and existing integration fixtures:
- **`examples/`:** Does not exist (`Test-Path examples` -> `False`).
- **Reusable Patterns Verified in Tests:**
  - `tests/integration/test_runner_sample_app.py`: Demonstrates loopback `127.0.0.1:<port>` stateful HTTP testing, `/login` token issuance, `Authorization: Bearer {{token}}` header substitution, and `POST` -> `GET` resource-ID extraction (`extract_vars`).
  - `tests/integration/test_cli_verification_e2e.py`: Demonstrates the full CLI verification workflow (`init` -> `requirements` -> `model generate`/`approve` -> `bindings` -> `verify --target` -> `runs show` -> `report export`).
  - **M4 `AssertionKind`s (`src/featureguard/oracle/models.py:78-87`):** `http_status`, `json_field_exists`, `json_field_equals`, `json_field_not_empty`, `body_contains`, `extracted_var_exists`.
  - **M4 `ImplementationStatus` (`src/featureguard/oracle/models.py:69-75`):** `implemented`, `partially_implemented`, `missing`, `unverified`.
  - **M1/M2 Loopback Policy (`src/featureguard/safety.py`):** `http://127.0.0.1:<port>` is permitted by default (`allow_loopback=True`); RFC1918 private IPs require `--allow-private-network`.

---

## 3. Recommended Repository Structure

```text
examples/
  README.md
  student_management/
    complete/
      app/
        __init__.py
        main.py          # FastAPI app factory & uvicorn entrypoint
        schemas.py       # Pydantic request/response models
        store.py         # Isolated in-memory repository (deterministic reset on restart)
      requirements/
        requirements.txt # Natural-language requirements (M3 UTF-8 format)
      artifacts/         # Pre-authored starter spec/bindings/assessments (no live LLM needed)
      README.md
    intentionally_imperfect/
      app/
        __init__.py
        main.py          # FastAPI app with deliberate, requirement-mapped flaws
        schemas.py
        store.py
      requirements/
        requirements.txt
      artifacts/
      README.md
```

*Note:* Placing pre-validated deterministic JSON fixtures (requirement spec, approved `ActionBinding` templates, or `--assessments-file` examples) alongside `requirements.txt` lets developers run the full workflow **without** requiring a live Ollama server, while still supporting live `requirements analyze` / `model generate --ai` if Ollama is running.

---

## 4. Complete Example Application Design (`complete/`)

A small, beginner-friendly FastAPI REST API (`127.0.0.1:8001` default):
- `POST /auth/register` — Register a user (`username`, `password`), returns `201` + `{user_id, username}` (rejects duplicate with `409`).
- `POST /auth/login` — Authenticate user, returns `200` + `{access_token, token_type: "bearer"}` (rejects invalid credentials with `401`).
- `POST /students` (Bearer auth) — Create student (`name`, `email`, `age >= 16`), returns `201` + `{id, name, email, status: "active"}` (Pydantic `422` on invalid input).
- `GET /students/{student_id}` (Bearer auth) — Retrieve student, returns `200` (or `404` if absent).
- `PUT /students/{student_id}` (Bearer auth) — Update student fields, returns `200` with updated record (or `404`).
- `DELETE /students/{student_id}` (Bearer auth) — Actually deletes student from `store`, returns `204` (subsequent `GET` returns `404`).

---

## 5. Imperfect Example Application Design & Requirement Gaps (`intentionally_imperfect/`)

Every deliberate flaw maps 1-to-1 to a documented requirement so developers see all four M4 verdicts:

1. **REQ-001 (User Registration & Login):** Correctly implemented (`POST /auth/register` -> `201`, `POST /auth/login` -> `200` with `access_token`) -> **`IMPLEMENTED`**.
2. **REQ-002 (Create Student & Validate Input):** `POST /students` creates a student (`201`), **but** `schemas.py` omits email/age validation so invalid input still returns `201` instead of `422` -> **`PARTIALLY_IMPLEMENTED`** (creation passes, validation assertion fails).
3. **REQ-003 (Delete Student):** `@app.delete("/students/{student_id}") def delete_student(...)` exists in `app/main.py` and returns `200 {"deleted": true}`, **but does not delete the record from `store`** — a subsequent `GET /students/{student_id}` still returns `200` instead of `404` -> **`MISSING`** (or `PARTIALLY_IMPLEMENTED` if `204` is asserted alongside `GET -> 404`; designing `DELETE` to return `204` while `GET` still returns `200` or returning wrong status makes the failure unambiguous).
4. **REQ-004 (Export Student Transcript / Audit Log):** Documented in `requirements.txt` as an ambiguous or unbound feature (no approved `ActionBinding` provided, or `REQ-004` marked `needs_clarification` / `INSUFFICIENT_EVIDENCE` without `--no-target` failing compilation) -> **`UNVERIFIED`**, demonstrating `UNVERIFIED != MISSING`.

---

## 6. Natural-Language Requirement Specifications

Stored in UTF-8 `requirements/requirements.txt` using clear, atomic sentences compatible with M3 `requirements analyze`:
- Clear actor (`"An authenticated administrator"` / `"A user"`), preconditions (`"after authenticating"`), action (`"can create a student record"`), expected outcomes (`"returning HTTP 201 with active status"`), and constraints (`"invalid student data must be rejected with HTTP 422"`).
- In `intentionally_imperfect/requirements/requirements.txt`, `REQ-004` is written concisely to show either unresolved ambiguity or missing runtime binding coverage.

---

## 7. Runtime Verification Scenarios (M2 + M4 Compatibility)

All assertions use **only** existing M4 `AssertionKind`s (`http_status`, `json_field_exists`, `json_field_equals`, `json_field_not_empty`, `body_contains`, `extracted_var_exists`):
- **Setup (`InitialStateSetup` + `--setup-authorized`):** `POST /auth/register` -> `POST /auth/login` extracting `token` (`access_token`) for `Authorization: Bearer {{token}}` headers.
- **Create & Retrieve:** `POST /students` (assert `http_status == 201`, `json_field_equals("status", "active")`, extract `student_id`) -> `GET /students/{{student_id}}` (assert `http_status == 200`).
- **Update:** `PUT /students/{{student_id}}` (assert `http_status == 200`, `json_field_equals("name", ...)`).
- **Delete & Confirm Absence:** `DELETE /students/{{student_id}}` -> `GET /students/{{student_id}}` (assert `http_status == 404`).
- **Gap Note (Verified):** M2/M4 cannot automatically infer negative boundary payloads without explicit `StateTransition` / `ActionBinding` entries; therefore, validation checks (`REQ-002`) must be represented as explicit transitions/bindings rather than invented by M4.

---

## 8. Static-Analysis Demonstration Scenarios (M5 / M9.4)

Running `featureguard code inspect --source examples/student_management/intentionally_imperfect/app --spec spec --save-as scan_01`:
- **Static Discovery:** Finds `delete_student` (`@app.delete("/students/{student_id}")`) and `export_transcript` (stub function) via AST/route extraction (`EvidenceOrigin.OBSERVED_FACT`).
- **Advisory Traceability (`code trace`):** Links `REQ-003` to `delete_student` (`MatchStrength.STRONG`, `INFERRED_RELATIONSHIP`) even though `delete_student` fails to remove the student at runtime!
- **Key Lesson:** Static code evidence (`code inspect`, `code trace`, `code evidence`) helps developers navigate the codebase, **never** proves runtime correctness, and **never** overrides M4 verdicts.

---

## 9. Expected Verdicts & Supporting Evidence

| Requirement | `complete/` Verdict | `intentionally_imperfect/` Verdict | Supporting Evidence |
|---|---|---|---|
| `REQ-001` (Auth) | `IMPLEMENTED` | `IMPLEMENTED` | `POST /auth/register` (201) + `POST /auth/login` (200, `access_token` extracted) |
| `REQ-002` (Create/Validate) | `IMPLEMENTED` | `PARTIALLY_IMPLEMENTED` | `POST /students` valid input passes (201); invalid input fails `http_status == 422` |
| `REQ-003` (Delete) | `IMPLEMENTED` | `MISSING` | Static `delete_student` exists (M5 advisory), but runtime `GET /students/{id}` after `DELETE` still returns `200` instead of `404` |
| `REQ-004` (Transcript/Stub) | *(N/A or `IMPLEMENTED`)* | `UNVERIFIED` | Unmapped/unexecuted assertion (`INSUFFICIENT_EVIDENCE`), explicitly distinct from `MISSING` |

---

## 10. Dependency & Startup Strategy

- **Dependencies:** Uses `fastapi`, `pydantic`, and `uvicorn` already in `pyproject.toml` — zero additional runtime dependencies.
- **State Storage:** Pure Python in-memory store (`dict` in `store.py`) reset cleanly per server process start (zero SQLite file-lock or cleanup issues on Windows).
- **Independent Execution:** Developer starts the candidate app in Terminal 1 (`python -m uvicorn ... --host 127.0.0.1 --port 8001`), and runs `featureguard` in Terminal 2 against `http://127.0.0.1:8001`. FeatureGuard never imports or starts the example app internally.

---

## 11. Windows Setup Instructions (Preview)

```powershell
# Terminal 1: Start candidate app independently
.\.venv\Scripts\python.exe -m uvicorn examples.student_management.intentionally_imperfect.app.main:app --host 127.0.0.1 --port 8001

# Terminal 2: Run FeatureGuard workflow in a temporary workspace
featureguard init StudentDemo --path C:\Temp\StudentDemo
featureguard --project-path C:\Temp\StudentDemo code inspect --source .\examples\student_management\intentionally_imperfect\app --save-as scan_01
featureguard --project-path C:\Temp\StudentDemo verify --target http://127.0.0.1:8001 --setup-authorized --run-id run-001
featureguard --project-path C:\Temp\StudentDemo runs show run-001
featureguard --project-path C:\Temp\StudentDemo report export run-001 --format markdown
```

---

## 12. Testing & Reproducibility Strategy

- Add automated integration tests (`tests/integration/test_examples_student_management.py`):
  - Spin up each example app (`complete` and `intentionally_imperfect`) on an ephemeral loopback port (`127.0.0.1:0` via `uvicorn` or `TestClient`/thread server) in isolated `tempfile.TemporaryDirectory()` workspaces.
  - Verify `CodeIntelService.analyze_source(...)` discovers routes/symbols without importing candidate modules.
  - Verify `verify` against `complete/` yields `pass` (`IMPLEMENTED`), and against `intentionally_imperfect/` reproduces the documented `IMPLEMENTED` / `PARTIALLY_IMPLEMENTED` / `MISSING` / `UNVERIFIED` contrast.
  - Verify zero live LLM calls required for deterministic fixture tests.

---

## 13. Security Considerations

- Both apps bind strictly to `127.0.0.1` (loopback).
- Pre-authored `ActionBinding` templates use `{{token}}` placeholders in `Authorization: Bearer {{token}}` — never hardcoded plaintext secrets.
- `model_approve` and `ActionBinding` approval remain mandatory; examples never suggest bypassing `--setup-authorized` or human review.
- `featureguard` inspects example source statically via `scan_project` (`code_intel`) without importing `examples.*` inside `src/featureguard/`.

---

## 14. Implementation Phases

- **M9.5A — Example Applications & Documentation:** Create `examples/README.md`, `examples/student_management/complete/`, and `examples/student_management/intentionally_imperfect/` (app, schemas, store, natural-language requirements, deterministic starter artifacts, and per-example `README.md`).
- **M9.5B — Automated Reproducibility Tests & README Link:** Add `tests/integration/test_examples_student_management.py` verifying startup, static code inspection, runtime verification verdicts, and report exports for both apps; run Ruff and full pytest suite.

---

## 15. Acceptance Criteria

1. Both example apps start cleanly on Windows with `uvicorn` using existing FeatureGuard dependencies.
2. `featureguard code inspect` / `code trace` / `code evidence` / `code export` work cleanly on both apps.
3. `complete/` passes runtime verification (`IMPLEMENTED`).
4. `intentionally_imperfect/` reproducibly demonstrates `IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `MISSING` (despite matching static route `delete_student`), and `UNVERIFIED`.
5. Automated tests pass under `pytest -W error::DeprecationWarning` and `ruff check src tests` reports 0 findings.

---

## 16. Risks & Unresolved Questions

1. **In-memory vs SQLite persistence:** In-memory store is recommended for zero Windows file-cleanup friction; confirm whether SQLite persistence is desired instead.
2. **Pre-authored deterministic specs/models vs live Ollama:** Providing optional deterministic JSON specs/models in `examples/.../artifacts/` allows CI and developers without Ollama to reproduce runtime verification immediately, while still documenting `requirements analyze` / `model generate --ai` for Ollama users.
