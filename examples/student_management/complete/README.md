# Student Management API — Complete Example

## 1. Application Purpose
A clean, minimal FastAPI REST API demonstrating a complete Student Management service for FeatureGuard verification.

## 2. Functional Requirements
Defined in [`requirements/requirements.txt`](requirements/requirements.txt):
- **REQ-001:** Register user (`POST /auth/register`) and authenticate (`POST /auth/login`) for a bearer token.
- **REQ-002:** Create student (`POST /students` -> `201`) with non-blank name, valid email, and `age >= 16`; reject invalid input (`422`).
- **REQ-003:** Retrieve (`GET /students/{student_id}`) and update (`PUT /students/{student_id}`) existing students (`200`).
- **REQ-004:** Delete student (`DELETE /students/{student_id}` -> `204`) so subsequent `GET` returns `404`.

## 3. Dependency Setup
No extra dependencies beyond FeatureGuard's runtime environment (`fastapi`, `pydantic`, `uvicorn`).

## 4. Startup & Port Configuration
Start the server independently on `127.0.0.1:8001`:
```powershell
.\.venv\Scripts\python.exe -m uvicorn examples.student_management.complete.app.main:app --host 127.0.0.1 --port 8001
```

## 5. Data Reset Procedure
State lives in an isolated `InMemoryStudentStore`. Stop (`Ctrl+C`) and restart `uvicorn` to reset all users and students cleanly.

## 6. FeatureGuard Workspace Setup & Source Inspection
In a second terminal:
```powershell
featureguard init StudentComplete --path C:\Temp\StudentComplete
featureguard --project-path C:\Temp\StudentComplete code inspect --source .\examples\student_management\complete\app --save-as scan_complete
featureguard --project-path C:\Temp\StudentComplete code export --format markdown --analysis scan_complete --out C:\Temp\StudentComplete\reports\code_complete.md
```

## 7. Verification Workflow
1. Analyze `requirements/requirements.txt` (with local Ollama running) via `featureguard --project-path C:\Temp\StudentComplete requirements analyze --file .\examples\student_management\complete\requirements\requirements.txt`.
2. Generate and approve the StateFlow model (`model generate --ai`, `model approve --export-template`, review & `model approve --reviewer <id> --assessments-file ...`).
3. Review [`artifacts/bindings_template.json`](artifacts/bindings_template.json), explicitly set `"approval_status": "approved"` after reviewing endpoints/placeholders, and import with `bindings import`.
4. Run verification:
   ```powershell
   featureguard --project-path C:\Temp\StudentComplete verify --target http://127.0.0.1:8001 --setup-authorized --run-id complete-001
   featureguard --project-path C:\Temp\StudentComplete runs show complete-001
   featureguard --project-path C:\Temp\StudentComplete report export complete-001 --format markdown
   ```

## 8. Expected Outcomes & Limitations
- Static `code inspect` extracts `files` (4), `schemas` (7), `dependencies` (7), and `symbols` (27); because route handlers are nested inside `create_app()`, M5 `extract_framework_routes` reports `routes: 0`.
- Runtime M4 verification reports `pass` / `IMPLEMENTED` for verified requirements.
- **Limitations:** M5 static evidence is advisory only; `artifacts/bindings_template.json` requires explicit human approval before `verify` will run.
