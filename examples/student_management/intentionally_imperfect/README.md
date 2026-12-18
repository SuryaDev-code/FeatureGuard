# Student Management API — Intentionally Imperfect Example

## 1. Application Purpose
A deliberately flawed FastAPI REST API demonstrating why FeatureGuard separates **advisory static code inspection (M5)** from **authoritative runtime verification (M4)** and surfaces `IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, and `UNVERIFIED` verdicts.

## 2. Functional Requirements & Intentional Implementation Gaps
Defined in [`requirements/requirements.txt`](requirements/requirements.txt):
- **REQ-001 (Auth) — Correctly Implemented:** `POST /auth/register` (`201`) and `POST /auth/login` (`200` + bearer token) work properly -> expected verdict: **`IMPLEMENTED`**.
- **REQ-002 (Create & Validate) — Deliberate Validation Gap:** `app/schemas.py` (`StudentCreateRequest`) omits email and `age >= 16` validation. Valid requests succeed (`201`), but invalid requests also return `201` instead of `422` -> expected verdict: **`PARTIALLY_IMPLEMENTED`**.
- **REQ-003 (Delete Student) — Deliberate Deletion Defect:** `app/main.py` exposes `@app.delete("/students/{student_id}")` and returns `204`, **but** `app/store.py` (`delete_student`) leaves the student record in `self._students`. A subsequent `GET /students/{student_id}` still returns `200` instead of `404` -> observed M4 verdict: **`PARTIALLY_IMPLEMENTED`** (M4 `_implementation_status_for_verdict` maps `OracleVerdictKind.FAIL` to `ImplementationStatus.PARTIALLY_IMPLEMENTED`).
- **REQ-004 (Export Official Transcript PDF) — Unimplemented / Unbound:** No endpoint or approved `ActionBinding` exists for transcript export -> expected verdict: **`UNVERIFIED`** (`INSUFFICIENT_EVIDENCE`, distinct from `MISSING`).

## 3. Dependency Setup, Startup & Port Configuration
No extra dependencies required. Start independently on `127.0.0.1:8002`:
```powershell
.\.venv\Scripts\python.exe -m uvicorn examples.student_management.intentionally_imperfect.app.main:app --host 127.0.0.1 --port 8002
```

## 4. Data Reset Procedure
State lives in an isolated `ImperfectStudentStore`. Stop (`Ctrl+C`) and restart `uvicorn` to reset all state cleanly.

## 5. FeatureGuard Workspace Setup & Static Inspection
```powershell
featureguard init StudentImperfect --path C:\Temp\StudentImperfect
featureguard --project-path C:\Temp\StudentImperfect code inspect --source .\examples\student_management\intentionally_imperfect\app --save-as scan_imperfect
featureguard --project-path C:\Temp\StudentImperfect code export --format markdown --analysis scan_imperfect --out C:\Temp\StudentImperfect\reports\code_imperfect.md
```
Notice that `code inspect` (and `code trace` with a spec) discovers the `delete_student` symbol in `app/store.py` (while nested `create_app()` handlers yield `routes: 0` in M5), illustrating that **static symbol presence does not prove runtime correctness**.

## 6. Verification Workflow & Report Interpretation
After analyzing `requirements/requirements.txt`, approving the StateFlow model, and explicitly approving reviewed bindings in [`artifacts/bindings_template.json`](artifacts/bindings_template.json):
```powershell
featureguard --project-path C:\Temp\StudentImperfect verify --target http://127.0.0.1:8002 --setup-authorized --run-id imperfect-001
featureguard --project-path C:\Temp\StudentImperfect runs show imperfect-001
featureguard --project-path C:\Temp\StudentImperfect report export imperfect-001 --format markdown
```
Inspect `runs show imperfect-001` to see `REQ-001` (`IMPLEMENTED`), `REQ-002` (`PARTIALLY_IMPLEMENTED`), `REQ-003` (`PARTIALLY_IMPLEMENTED` with `GET` `200 != 404` runtime citation), and `REQ-004` (`UNVERIFIED` — never reported as `MISSING`).

## 7. Limitations
- `artifacts/bindings_template.json` starts as `pending_approval` and uses `{{token}}` / `{{student_id}}` placeholders; human review/approval is required before `verify` will execute.
- `REQ-002` negative validation testing requires explicit transitions/bindings for invalid input; M2/M4 do not invent invalid payloads automatically.
