# SpecTrace — ESC-1.2 Live Verification Summary

**Date:** 2026-12-25  
**Git Branch / HEAD:** `master` @ `e4436146cf9bd00274dc85b00557b19f123189fd` (with uncommitted M20.1–M20.6 preserved; M20 is **not** part of the submission demo)  
**Product / Package:** SpecTrace (`featureguard` `0.2.0rc1`)  
**Python Version:** `Python 3.14.3` (Windows)

---

## 1. Fresh Non-Editable Installation Result
- **Status:** **PASS**
- **Method:** Built wheel `featureguard-0.2.0rc1-py3-none-any.whl` into a temporary directory using `pip wheel --no-deps`, then installed non-editably into a brand-new temporary venv (`%TEMP%\spectrace_esc12_venv`).
- **Startup & Help:** `featureguard --version` → `featureguard 0.2.0rc1` (exit `0`), `featureguard doctor` → `OK`, zero warnings/errors (exit `0`), `featureguard --help` → exit `0`.
- **Logs:** [`environment.txt`](environment.txt), [`fresh_install_log.txt`](fresh_install_log.txt).

---

## 2. Live Demonstration Results

### Complete Example (`examples/student_management/complete`)
- **Log:** [`complete_demo_log.txt`](complete_demo_log.txt)
- **Project init / info / validate:** All exit `0`.
- **M5 static inspection (`code inspect`):** 4 files, 27 symbols, 7 schemas, 7 dependencies, `routes: 0` (known factory-nested `create_app()` limitation), exit `0`.
- **M10 deep analysis (`code analyze --deep`):** 4 modules, 31 symbols, 7 routes, 59 call-graph edges, 334/315 data-flow nodes/edges, 9/35 execution-path summaries/paths, `Complete: False`, `Truncated: False`, exit `0`.
- **M2 controlled HTTP execution:** 8 steps executed on loopback, status codes `[201, 200, 201, 422, 200, 200, 204, 404]`.
- **M4 deterministic verdicts (fresh CLI `runs show`):**
  - `REQ-001`: `IMPLEMENTED` (`pass`, 2/2 assertions)
  - `REQ-002`: `IMPLEMENTED` (`pass`, 2/2 assertions)
  - `REQ-003`: `IMPLEMENTED` (`pass`, 2/2 assertions)
  - `REQ-004`: `IMPLEMENTED` (`pass`, 2/2 assertions)
- **M18 coverage & M19 sidecar reload (fresh CLI `coverage analyze`):** `Assertion Metadata: LOADED` from `demo_complete_01.54d354ba9e27.assertion_meta.json`; all 4 requirements `SUFFICIENT` (`REQ-003` has `s=1`), `0` coverage gaps, exit `0`.
- **Report exports:** JSON (`demo_complete_01_report.json`) and Markdown (`demo_complete_01_report.md`) both exit `0`.

### Intentionally Imperfect Example (`examples/student_management/intentionally_imperfect`)
- **Log:** [`imperfect_demo_log.txt`](imperfect_demo_log.txt)
- **Project init / info / validate:** All exit `0`.
- **M5 static inspection (`code inspect`):** 4 files, 24 symbols, 7 schemas, 7 dependencies, `routes: 0`, exit `0`.
- **M10 deep analysis (`code analyze --deep`):** 4 modules, 28 symbols, 7 routes, 50 call-graph edges, 278/272 data-flow nodes/edges, 9/35 execution-path summaries/paths, `Complete: False`, `Truncated: False`, exit `0`.
- **M2 controlled HTTP execution:** 6 steps executed on loopback, status codes `[201, 200, 201, 201, 204, 200]`.
- **M4 deterministic verdicts (fresh CLI `runs show`):**
  - `REQ-001`: `IMPLEMENTED` (`pass`, 2/2 assertions)
  - `REQ-002`: `PARTIALLY_IMPLEMENTED` (`fail`, 1 passed / 1 failed: observed `201`, expected `422`)
  - `REQ-003`: `PARTIALLY_IMPLEMENTED` (`fail`, 0 passed / 1 failed: observed `200`, expected `404`)
  - `REQ-004`: `UNVERIFIED` (`insufficient_evidence`, no `RequirementBinding`)
- **M18 coverage & M19 sidecar reload (fresh CLI `coverage analyze`):** `Assertion Metadata: LOADED` from `demo_imperfect_01.f7e7ac0fbf89.assertion_meta.json`; `REQ-001` `SUFFICIENT`, `REQ-002` `PARTIAL`, `REQ-003` `PARTIAL`, `REQ-004` `UNEXERCISED`; `2` coverage gaps (`gap-7caa5771fdd3` POTENTIAL `static_only_path`, `gap-db5a2a4a1a71` CONFIRMED `unexercised_claim`), exit `0`.
- **Report exports:** JSON (`demo_imperfect_01_report.json`) and Markdown (`demo_imperfect_01_report.md`) both exit `0`.

---

## 3. Observations & Minor Honest Findings
- **Observed CLI display quirk:** `featureguard coverage analyze` printed `Run ID: none` in its header while still correctly loading the run and its M19 sidecar (`Assertion Metadata: LOADED`). Logged as a minor polish item (no source code modified in ESC-1.2).
- **Expected M5/M10 notices:** `code inspect` reports `routes: 0` on factory-nested FastAPI apps (while `code analyze --deep` discovers all 7 routes), and `code analyze --deep` prints `Complete: False`, `Truncated: False` with a partial-evidence warning.
- **Unverified optional step:** Live Ollama M3 requirement extraction was not run (Ollama is optional; deterministic specs were persisted directly).
- **Not copied into repo:** Generated demo workspaces and report files lived in `%TEMP%\spectrace_esc12_demo` and were removed during cleanup so no temporary run artifacts pollute the repository.
