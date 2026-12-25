# SpecTrace — ESC-1.5 Final Emergency Submission Freeze Manifest

**Freeze status:** Documented, reproducible emergency checkpoint (not a Git tag/release)  
**Date:** 2026-12-25  
**Product:** SpecTrace (`featureguard` `0.2.0rc1`)  
**Git base commit:** `master` @ `e4436146cf9bd00274dc85b00557b19f123189fd` (M19)  
**Long-term roadmap:** M20.1–M20.6 local uncommitted files are preserved untouched and are **not required** for the emergency submission.

---

## 1. Exact Reproduction Procedure (For Faculty Evaluator)

### A. Build & install wheel in a fresh environment (no editable install)
```powershell
python -m venv .venv_eval
.\.venv_eval\Scripts\python.exe -m pip wheel --no-deps --wheel-dir .\.wheel_eval .
.\.venv_eval\Scripts\python.exe -m pip install .\.wheel_eval\featureguard-0.2.0rc1-py3-none-any.whl
.\.venv_eval\Scripts\featureguard.exe --version
.\.venv_eval\Scripts\featureguard.exe doctor
```

### B. Launch the local SpecTrace dashboard (loopback only)
```powershell
.\.venv_eval\Scripts\featureguard.exe dashboard `
  --port 8765 `
  --source-root complete=.\examples\student_management\complete\app `
  --source-root imperfect=.\examples\student_management\intentionally_imperfect\app
```
Open `http://127.0.0.1:8765` in a browser. Press `Ctrl+C` in the terminal to stop cleanly.

### C. CLI fallback (no browser required)
```powershell
featureguard code inspect --source .\examples\student_management\complete\app
featureguard code inspect --source .\examples\student_management\intentionally_imperfect\app
python -m pytest tests/integration/test_examples_student_management.py -v
```

---

## 2. Sample Applications
- **Complete:** `examples/student_management/complete` — M4 verdicts: `REQ-001`–`REQ-004` all **`IMPLEMENTED`** (`pass`); M18/M19: `loaded`, 4 `SUFFICIENT`, `0` gaps.
- **Intentionally Imperfect:** `examples/student_management/intentionally_imperfect` — M4 verdicts: `REQ-001` `IMPLEMENTED`, `REQ-002` `PARTIALLY_IMPLEMENTED` (`201` vs `422`), `REQ-003` `PARTIALLY_IMPLEMENTED` (`200` vs `404`), `REQ-004` `UNVERIFIED`; M18/M19: `loaded`, 1 `SUFFICIENT` / 2 `PARTIAL` / 1 `UNEXERCISED`, `2` gaps.

---

## 3. Verification Tiers (Honest Status Matrix)

| Capability | Status | Evidence |
|---|---|---|
| CLI workflow (M1–M19) | **Fresh-install & Automated-test verified** | `docs/submission/evidence/verification_summary.md`, `complete_demo_log.txt`, `imperfect_demo_log.txt` |
| Local dashboard (8 pages) & launcher (`featureguard dashboard`) | **Fresh-install, Live HTTP & Automated-test verified** | `docs/submission/evidence/live_dashboard_http_check.txt`, `tests/unit/test_dashboard_foundation.py`, `tests/unit/test_dashboard_cli.py` |
| Wheel static asset bundling (`index.html`, `styles.css`, `app.js`) | **Fresh-install verified** | `docs/submission/evidence/esc15_final_freeze_log.txt` |
| Interactive browser screenshots | **NOT YET CAPTURED (Manual step)** | Chrome remote debugging (`DevToolsActivePort`) unavailable in automated session; see Section 4. |
| M20 OpenAPI Contract Intelligence | **In progress (excluded from submission)** | Local uncommitted files under `src/featureguard/contracts/` |
| Native HTML/PDF report export | **Not implemented** | JSON and Markdown only |
| Live Ollama M3 extraction | **Optional / unverified in freeze run** | Requires local Ollama server (`127.0.0.1:11434`) |

---

## 4. Manual Browser Screenshot Instructions (For Submission Deck)
1. Run the launch command in Section 1B.
2. Open `http://127.0.0.1:8765` in Chrome or Edge.
3. Capture genuine screenshots into `docs/submission/evidence/screenshots/`:
   - `01_overview.png`
   - `02_requirements.png`
   - `03_code_intelligence.png` (M5 & M10)
   - `04_verification.png`
   - `05_results_imperfect.png`
   - `06_coverage_traceability.png`
   - `07_reports_preview.png`

---

## 5. Academic Report Structure Mapping
1. **Problem Statement & Objectives:** Independent verification of AI-generated REST APIs without trusting candidate source code or candidate-authored tests.
2. **Proposed Solution & Architecture:** See `docs/submission/architecture.md` (strict separation of advisory M3/M5/M10/M11/M16–M18 vs. controlled M2 execution vs. sole M4 verdict authority vs. M19 persistent sidecars).
3. **Implementation Technologies:** Python `>=3.13`, FastAPI, Uvicorn, Pydantic v2, httpx/httpcore, vanilla HTML/CSS/JS, zero paid APIs/cloud services.
4. **Verification Methodology & Results:** Reproducible Student Management `complete` and `intentionally_imperfect` runs (Section 2 above). *Note: SpecTrace evaluates tested runtime scenarios deterministically; it does not mathematically prove arbitrary program correctness.*
5. **Limitations & Future Scope:** M5 `routes: 0` on factory-nested FastAPI apps (M10 finds all 7), JSON/Markdown reports only, loopback-only dashboard, M20+ OpenAPI contract intelligence as future work.
