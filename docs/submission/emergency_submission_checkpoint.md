# SpecTrace — Emergency Submission Checkpoint (ESC-1)

**Document status:** Active planning baseline (documentation only)  
**Workstream:** ESC (parallel submission-readiness track — does **not** replace, interrupt, or abandon the M20–M25 engineering roadmap)  
**Last updated:** 2026-12-25  
**Repository / package:** `FeatureGuard` (`featureguard` `0.2.0rc1`, product name: **SpecTrace**)  
**Last committed & pushed baseline:** `master` @ `e4436146cf9bd00274dc85b00557b19f123189fd` (M19 — Persistent Verification Traceability; CI #8 and Security #8 passed)  
**Current uncommitted local work (preserved):** M20.1–M20.6 (`docs/architecture/m20_*.md`, `src/featureguard/contracts/`, `tests/unit/test_contract_*.py`) — verified locally at `523 passed, 6 skipped, 212 subtests passed`, Ruff `All checks passed!`.

---

## 1. Objective

Ensure **SpecTrace** always has a **presentable, runnable, demonstrable, and reproducible** version that can be submitted for college evaluation if active development must stop unexpectedly.

ESC-1 establishes the acceptance criteria, operating rules, honest readiness tracker, and freeze procedure for this emergency submission checkpoint. It does **not** implement dashboard or product features and does **not** alter any M1–M20 milestone code.

> **Relationship to M20–M25:** The core engineering roadmap (including ongoing M20 OpenAPI Contract Intelligence and future M21–M25 milestones) continues independently. At any point, the emergency checkpoint can be frozen from the last known-good committed baseline (`e443614` or a later verified checkpoint commit) without discarding in-progress work.

---

## 2. Checkpoint Rules

1. **Use completed capabilities first:** Base the submission strictly on verified, working capabilities (M1–M19 on `master`, plus M20 only if later committed and verified).
2. **Zero dependency on unfinished milestones:** Never make the emergency demo or submission depend on unimplemented M20.7+, dashboard, or M21–M25 features.
3. **Maintain a known-good demo workflow:** Keep the loopback Student Management examples (`complete` and `intentionally_imperfect`) runnable and verified end-to-end.
4. **Record incomplete features honestly:** Document known gaps and limitations clearly (no claimed features that do not exist).
5. **Keep the checkpoint reproducible and recoverable:** All verification steps must run from a clean virtual environment with exact commands and recorded outputs.
6. **Zero paid requirements:** No paid APIs, mandatory cloud services, paid API keys, or commercial subscriptions. Local [Ollama](https://ollama.com/) is strictly optional; all core deterministic workflows run offline on loopback.
7. **Preserve architectural responsibilities:**
   - **M2** owns controlled, deterministic HTTP execution and secret-safe `ExecutionTrace` capture.
   - **M4** remains the **sole deterministic verdict authority** (`IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `MISSING`, `UNVERIFIED`). Static analysis, AI explanations, knowledge, and coverage never override M4.
   - **M18** owns deterministic verification coverage, assertion-strength classification, and evidence-sufficiency reporting.
   - **M19** owns immutable, digest-addressed persistent verification traceability sidecars (`*.assertion_meta.json`).

---

## 3. Readiness Tracking Matrix

Statuses allowed: `NOT STARTED`, `IN PROGRESS`, `VERIFIED`.

| # | Acceptance Criterion | Status | Current Verified State / Evidence | Missing Evidence / Gap |
|---|---|---|---|---|
| 1 | **Professional SpecTrace identity and product description** | `IN PROGRESS` | Product rename to **SpecTrace** is adopted in new M20.5/M20.6 docs and code comments. Package metadata in `pyproject.toml` (`featureguard` `0.2.0rc1`) is valid. | `README.md`, `examples/README.md`, and CLI help text still display **FeatureGuard**. |
| 2 | **Runnable local application** | `VERIFIED` | ESC-1.2 built wheel `featureguard-0.2.0rc1-py3-none-any.whl`, installed non-editably in fresh venv (`Python 3.14.3`), and verified `--version`, `--help`, and `doctor` exit `0` (`docs/submission/evidence/fresh_install_log.txt`). | None for CLI runtime. |
| 3 | **Presentable dashboard and core user workflow** | `VERIFIED` | All 8 local dashboard pages implemented in `src/featureguard/dashboard/` and launchable via `featureguard dashboard` (`127.0.0.1:8765`, `--port` override, optional `--source-root ID=PATH`). Live HTTP E2E probe passed against fresh non-editable wheel for both Student Management workspaces (`docs/submission/evidence/live_dashboard_http_check.txt`). Verified in `tests/unit/test_dashboard_foundation.py` and `tests/unit/test_dashboard_cli.py`. | Interactive Chrome screenshots require Chrome remote debugging enabled (`chrome://inspect/#remote-debugging`). |
| 4 | **Project and requirement management** | `VERIFIED` | `init`, `project info/validate`, `requirements analyze/list/show/review`, `model generate/inspect/approve`, and `bindings init/import/show` implemented and tested across M3/M6/M8. | Capture fresh screenshots/terminal logs for submission package. |
| 5 | **Static code analysis demonstration** | `VERIFIED` | M5 shallow (`code inspect`, `trace`, `evidence`, `export`) and M10 deep (`code analyze --deep`) advisory static analysis implemented, tested, and verified on both Student Management examples. | Document the known M5 limitation (`routes: 0` on FastAPI apps defined inside `create_app()`). |
| 6 | **Controlled verification using M2** | `VERIFIED` | Loopback-pinned HTTP execution, URL/DNS SSRF validation, `env:<VAR>` secret references, response/deadline limits, and secret-safe redaction verified (`verify`, `test_examples_student_management.py`). | Re-run live loopback demo script at freeze time. |
| 7 | **Deterministic M4 verdict presentation** | `VERIFIED` | M4 oracle produces authoritative verdicts (`IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `MISSING`, `UNVERIFIED`) on both Student Management examples (`runs list/show`). | Capture clean terminal/report output evidence for demo deck. |
| 8 | **M18 coverage and evidence reporting** | `VERIFIED` | `coverage analyze` computes assertion-strength counts (`WEAK`/`MODERATE`/`STRONG`), evidence sufficiency, and coverage gaps. M19 digest-addressed sidecars enable fresh-process CLI coverage reloads (`e443614`). | Capture fresh CLI coverage report output from a persisted run for submission evidence. |
| 9 | **Exportable, readable reports** | `VERIFIED` | `report export <run_id> --format json\|markdown`, `code export`, and `diagnose workflow --format json\|markdown` export sanitized JSON/Markdown reports. | HTML/PDF export is not implemented (documented limitation); convert Markdown to PDF manually if required by college format. |
| 10 | **Working sample application and reproducible demonstration** | `VERIFIED` | `examples/student_management/complete` (port `8001`) and `examples/student_management/intentionally_imperfect` (port `8002`) with `requirements.txt`, `bindings_template.json`, and `tests/integration/test_examples_student_management.py`. | Package a single copy-pasteable demo runbook/script verified start-to-finish. |
| 11 | **README, installation guide, user guide and architecture documentation** | `IN PROGRESS` | `README.md` modernized to **SpecTrace** covering M1–M19 and CLI commands (`candidate`, `knowledge`, `coverage`). `docs/submission/architecture.md` (Mermaid diagram) and `docs/submission/demo_script.md` added. | Final academic report draft still lives outside `docs/submission/`. Legacy **FeatureGuard** wording remains in CLI `--help` and `examples/README.md`. |
| 12 | **Architecture diagram, screenshots and demonstration script** | `IN PROGRESS` | `docs/submission/architecture.md` (Mermaid diagram) and `docs/submission/demo_script.md` created; live execution logs captured in `docs/submission/evidence/`. | Optional rendered diagram image / terminal screenshots if required by evaluation rubric. |
| 13 | **Fresh-environment setup and regression-test verification** | `VERIFIED` | ESC-1.2 verified clean non-editable wheel install (`featureguard-0.2.0rc1-py3-none-any.whl`) in a fresh `Python 3.14.3` venv + live loopback demos for both Student Management apps (`docs/submission/evidence/verification_summary.md`). Full regression suite: `523 passed, 6 skipped, 212 subtests passed`, Ruff clean. | Optional live Ollama M3 extraction remains untested (optional component). |

### Readiness Summary
- **VERIFIED:** 10 / 13 criteria
- **IN PROGRESS:** 3 / 13 criteria
- **NOT STARTED:** 0 / 13 criteria

---

## 4. Honest Record of Current Limitations

These limitations must be disclosed honestly if an emergency submission is triggered today:

1. **Loopback-only local dashboard:** All 8 dashboard pages are implemented, tested, and launchable via `featureguard dashboard` (`127.0.0.1:8765`). No public-network binding option is exposed.
2. **Legacy branding in existing docs/CLI:** `README.md`, `examples/README.md`, package name (`featureguard`), and CLI command name (`featureguard`) still use the original name.
3. **README lags behind M16–M19 CLI commands:** `src/featureguard/cli/commands/` includes `knowledge.py`, `coverage.py`, and `candidate.py`, which are not yet documented in `README.md`'s command table.
4. **M5 route discovery on app factories:** Both Student Management examples define routes inside `create_app()`, so M5 `code inspect` reports `routes: 0` while still extracting files, schemas, dependencies, and symbols.
5. **Report export formats:** Only sanitized JSON and Markdown are generated natively (no built-in HTML/PDF export).
6. **CLI reproduction boundary:** `diagnose prepare-reproduction` creates a fingerprinted approval request without sending HTTP requests; approved execution is currently exposed only via `DiagnosticsService.execute_reproduction()` in Python.
7. **Optional dependencies:** `PyYAML` (YAML OpenAPI input in M20) and local `Ollama` (optional AI enrichment/explanation in M7) are not bundled as mandatory runtime dependencies.
8. **Optional/platform-skipped tests:** On unprivileged Windows hosts, 4 symlink tests, 1 opt-in live Ollama test, and (without `PyYAML`) 1 YAML security test are skipped.
9. **Unfinished roadmap items:** M20.7+ (contract CLI/review integration) and M21–M25 are not started and are **excluded** from emergency submission claims.

---

## 5. Freeze Procedure (Without Losing Ongoing Work)

Follow these steps when preparing or triggering an emergency submission freeze:

### Step 1 — Identify the last known-good state
- Confirm the last committed, CI-green commit on `master` (currently `e4436146cf9bd00274dc85b00557b19f123189fd`, M19).
- Record `git rev-parse HEAD`, `git branch --show-current`, and `git status --short`.
- **Do not reset, discard, or delete uncommitted development work** (such as M20.1–M20.6). If you need a clean snapshot of the committed baseline, export it into a separate temporary folder using `git worktree add ..\SpecTrace-ESC-Freeze <commit>` or `git archive`.

### Step 2 — Run the complete regression suite
From the frozen checkout using the project Python environment (`>=3.13`):

```powershell
python -m pytest -W error::DeprecationWarning -q -rs
ruff check src tests examples
git diff --check
```

Record exact passed, failed, skipped, and subtest counts, plus any expected environment skips.

### Step 3 — Verify a fresh installation
In a brand-new virtual environment outside the repo:

```powershell
python -m venv %TEMP%\spectrace_esc_venv
%TEMP%\spectrace_esc_venv\Scripts\python.exe -m pip install .
%TEMP%\spectrace_esc_venv\Scripts\featureguard.exe --version
%TEMP%\spectrace_esc_venv\Scripts\featureguard.exe --help
%TEMP%\spectrace_esc_venv\Scripts\featureguard.exe doctor
```

Confirm exit code `0`, package version matches `pyproject.toml`, and no missing runtime imports occur. Remove the temporary venv after recording the log.

### Step 4 — Capture demonstration evidence and screenshots
Using the Student Management examples in loopback mode:
1. Run static inspection (`featureguard code inspect`) on both `complete` and `intentionally_imperfect`.
2. Start each example app on `127.0.0.1:8001` / `127.0.0.1:8002` and run the verification workflow (`tests/integration/test_examples_student_management.py` and CLI `verify`).
3. Inspect runs (`runs list`, `runs show`) showing M4 verdicts (`IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `UNVERIFIED`).
4. Run `coverage analyze` on a persisted run to demonstrate M18 coverage and M19 sidecar reload.
5. Export sanitized JSON and Markdown reports (`report export`).
6. Save terminal output logs, exported reports, and screenshots into a dedicated submission evidence bundle (do not commit temporary run workspaces into source directories).

### Step 5 — Freeze without losing ongoing work
- Create an isolated submission copy/branch **only when authorized** (e.g., `git worktree` from the verified commit, or a zip archive of the clean baseline + exported evidence + academic report).
- Tagging, releasing, committing, pushing, or bumping versions requires explicit authorization and must never happen silently during routine checkpoint updates.
- Resume M20–M25 development in the primary working tree untouched.

---

## 6. Recommended Next Action

To raise ESC readiness from **8/13 verified** to a rock-solid submission checkpoint with minimal disruption to M20:

1. **Create a concise, verified demo script** (`docs/submission/demo_script.md`) walking through the existing Student Management `complete` and `intentionally_imperfect` CLI workflow end-to-end (M5 → M2 → M4 → M18/M19 → Markdown/JSON report export).
2. **Add an exported architecture diagram** and update `README.md` branding/CLI table to reflect **SpecTrace** and M16–M19 commands.
3. **Decide separately** whether a lightweight local read-only dashboard is required for the college demo or whether the polished CLI + exported reports satisfy the evaluation rubric.
