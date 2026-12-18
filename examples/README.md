# FeatureGuard Runnable Example Applications

This directory contains self-contained, beginner-friendly REST APIs demonstrating how FeatureGuard verifies AI-generated software against natural-language requirements.

## Examples

| Example | Default Loopback URL | Purpose |
|---|---|---|
| [`student_management/complete`](student_management/complete/README.md) | `http://127.0.0.1:8001` | Clean Student Management API passing static inspection and M4 runtime verification (`IMPLEMENTED` for `REQ-001`–`REQ-004`). |
| [`student_management/intentionally_imperfect`](student_management/intentionally_imperfect/README.md) | `http://127.0.0.1:8002` | Deliberately imperfect API contrasting advisory M5 inspection against M4 runtime verdicts (`IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `UNVERIFIED`). |

## Demonstration Path

1. **Inspect static source code (M5 advisory):**
   ```powershell
   featureguard code inspect --source .\examples\student_management\complete\app
   featureguard code inspect --source .\examples\student_management\intentionally_imperfect\app
   ```
2. **Start a candidate application independently:**
   ```powershell
   python -m uvicorn examples.student_management.complete.app.main:app --host 127.0.0.1 --port 8001
   # or
   python -m uvicorn examples.student_management.intentionally_imperfect.app.main:app --host 127.0.0.1 --port 8002
   ```
3. **Run the automated integration suite:**
   ```powershell
   python -m pytest tests/integration/test_examples_student_management.py -v
   ```

## Observed M4 Verdicts

- **Complete (`student_management/complete`):** `REQ-001` (`IMPLEMENTED`), `REQ-002` (`IMPLEMENTED`), `REQ-003` (`IMPLEMENTED`), `REQ-004` (`IMPLEMENTED`).
- **Intentionally Imperfect (`student_management/intentionally_imperfect`):**
  - `REQ-001` (Auth): `IMPLEMENTED`
  - `REQ-002` (Create & validate): `PARTIALLY_IMPLEMENTED` (invalid student payload returns `201` instead of `422`)
  - `REQ-003` (Delete student): `PARTIALLY_IMPLEMENTED` (`DELETE` returns `204`, subsequent `GET` returns `200` instead of `404`; M4 maps `OracleVerdictKind.FAIL` to `ImplementationStatus.PARTIALLY_IMPLEMENTED`)
  - `REQ-004` (Export transcript PDF): `UNVERIFIED` (unbound/unimplemented)

## Known Static Analysis Limitation (M5)

Both example apps define FastAPI route handlers inside `create_app()` for clean in-memory state isolation. Because M5 `extract_framework_routes` currently inspects top-level module functions (`mod.tree.body`) and module-level receiver bindings, `featureguard code inspect` reports `routes: 0` on both examples while still extracting `files` (4), `schemas` (7), `dependencies` (7), and `symbols` (27 complete / 24 imperfect).

## Prerequisites & Security Model

- Uses `fastapi`, `pydantic`, and `uvicorn` already declared in FeatureGuard's runtime dependencies.
- Each application binds strictly to loopback (`127.0.0.1`), permitted by FeatureGuard's default `allow_loopback=True` URL safety policy.
- Candidate applications are started independently; FeatureGuard never imports or executes candidate modules.
- Starter `ActionBinding` templates in `artifacts/bindings_template.json` default to `"approval_status": "pending_approval"` and use `{{token}}` / `{{student_id}}` placeholders (never plaintext credentials).
