# SpecTrace — Reproducible Demonstration Script (ESC-1.1)

**Product name:** SpecTrace (package & CLI: `featureguard` `0.2.0rc1`)  
**Scope:** Emergency submission demonstration using only verified, completed capabilities (M1–M19).  
**Sample applications:**
- `examples/student_management/complete` (loopback `http://127.0.0.1:8001`)
- `examples/student_management/intentionally_imperfect` (loopback `http://127.0.0.1:8002`)

> **Important honesty note:** Every command below has been verified against the installed `featureguard` CLI (`featureguard --help` and command handlers). No paid APIs, cloud services, or live Ollama server are required for the deterministic demonstration path. Where a step requires live execution against a freshly initialized demo workspace, it is explicitly marked **Live Verification Required** vs. **Previously Verified Behaviour**.

---

## Prerequisites & Environment Check

- Python `>=3.13` (verified on Python `3.14.3`)
- Local repository checkout and installed `featureguard` entry point (`pip install -e ".[test]"` or `pip install .`)
- Shell: Windows PowerShell 5.1+

```powershell
# Confirm installed CLI version and local environment readiness
featureguard --version
featureguard doctor
```

- **Expected output:** Package version `0.2.0rc1`; `doctor` checks Python runtime, schemas, config, and workspace status (`OK`, exit code `0`).
- **Module responsible:** M8 CLI / `DoctorService`.
- **Verification status:** Previously verified.

---

## Step 1 — Project Initialization

Create a temporary, isolated demo workspace outside `src/` so the repository stays clean.

```powershell
$DEMO = Join-Path $env:TEMP "SpecTraceDemo"
featureguard init StudentMgmtDemo --path $DEMO --description "ESC-1.1 Student Management demonstration"
featureguard --project-path $DEMO project info
featureguard --project-path $DEMO project validate
```

- **Expected output:** Creates `featureguard.json` and workspace directories (`specs/`, `models/`, `bindings/`, `runs/`, etc.) without overwriting existing projects; `project validate` reports valid layout (exit code `0`).
- **Presenter explanation:** SpecTrace isolates every verification project in a deterministic, versioned workspace with strict schema validation and no plaintext secrets on disk.
- **Module responsible:** M8 Workspace Persistence (`src/featureguard/project/`).
- **Verification status:** Live Verification Required for fresh `$DEMO` path (command shape verified).

---

## Step 2 — Requirement Preparation

SpecTrace derives expected behaviour strictly from natural-language requirements — never from candidate source code or candidate-authored tests.

Both examples ship ready-to-inspect requirement files:
- `examples/student_management/complete/requirements/requirements.txt`
- `examples/student_management/intentionally_imperfect/requirements/requirements.txt`

```powershell
Get-Content .\examples\student_management\complete\requirements\requirements.txt
```

If local [Ollama](https://ollama.com/) is installed and running, you can also run live M3 requirement extraction:

```powershell
# Optional (requires local Ollama on 127.0.0.1 / ::1)
featureguard --project-path $DEMO doctor --check-provider
featureguard --project-path $DEMO requirements analyze --file .\examples\student_management\complete\requirements\requirements.txt --spec-name complete_spec
featureguard --project-path $DEMO requirements show complete_spec
```

- **Expected output (optional live M3):** Persists a grounded `ExpectedBehaviourSpec` with provenance (`EXPLICIT`, `INFERRED`, `UNSPECIFIED`, `CONFLICTING`, `CLARIFIED`) and any open ambiguities.
- **Deterministic offline path:** If Ollama is unavailable, proceed directly to the automated Student Management integration suite in Steps 4–5 (which supplies grounded specs directly without needing an LLM).
- **Presenter explanation:** Requirement Intelligence (M3) separates what the user asked for from what the app actually implements, and flags ambiguities for explicit human review rather than guessing.
- **Module responsible:** M3 Requirement Intelligence (`src/featureguard/requirements/`), M7 optional `OllamaProvider`.
- **Verification status:** Optional live Ollama path requires local LLM (**Live Verification Required**).

---

## Step 3 — Static Code Analysis (M5 Shallow & M10 Deep — Advisory)

Inspect both candidate applications statically **without importing or executing candidate code**.

```powershell
# M5 shallow inspection
featureguard code inspect --source .\examples\student_management\complete\app
featureguard code inspect --source .\examples\student_management\intentionally_imperfect\app

# M10 deep structural analysis (opt-in, advisory)
featureguard code analyze --deep --source .\examples\student_management\complete\app
featureguard code analyze --deep --source .\examples\student_management\intentionally_imperfect\app
```

- **Previously verified observable result:**
  - `complete/app`: 4 files, 7 schemas, 7 dependencies, 27 symbols, `routes: 0`.
  - `intentionally_imperfect/app`: 4 files, 7 schemas, 7 dependencies, 24 symbols, `routes: 0`.
- **Known limitation to state honestly:** Both example apps define FastAPI routes inside `create_app()` for clean in-memory state isolation. Because M5 `extract_framework_routes` inspects top-level module functions and module-level receiver bindings, it reports `routes: 0` on both examples while still extracting files, schemas, dependencies, and symbols.
- **Presenter explanation:** Static analysis (M5/M10) provides **advisory** structural context (symbols, call graphs, data flow, execution paths) and never executes candidate code or produces pass/fail verdicts.
- **Module responsible:** M5 Static Code Intelligence & M10 Deep Code Intelligence (`src/featureguard/code_intel/`).
- **Verification status:** Previously verified on both examples (re-run at freeze time for fresh screenshots).

---

## Step 4 — Controlled HTTP Verification (M2)

Start a candidate application independently on loopback, or run the self-contained integration suite that starts both apps on ephemeral loopback sockets and executes M2 HTTP sequences.

### Option A — Automated reproducible suite (recommended for reliable demos)

```powershell
python -m pytest tests/integration/test_examples_student_management.py -v
```

### Option B — Manual candidate startup (two terminals)

Terminal 1 (complete app):
```powershell
python -m uvicorn examples.student_management.complete.app.main:app --host 127.0.0.1 --port 8001
```

Terminal 2 (intentionally imperfect app):
```powershell
python -m uvicorn examples.student_management.intentionally_imperfect.app.main:app --host 127.0.0.1 --port 8002
```

For a CLI-driven verification run against a live target once you have an approved candidate model and imported `ActionBinding`s (see `examples/student_management/*/artifacts/bindings_template.json`):

```powershell
# Inspect or import user-authored bindings (never plaintext secrets; uses {{var}} placeholders)
featureguard --project-path $DEMO bindings import --file .\examples\student_management\complete\artifacts\bindings_template.json --name complete_bindings

# Execute controlled Path C verification (requires approved model + bindings)
featureguard --project-path $DEMO verify --target http://127.0.0.1:8001 --setup-authorized --run-id demo_complete_01
```

- **Note on `bindings_template.json`:** Starter templates ship with `"approval_status": "pending_approval"` and `{{token}}` / `{{student_id}}` placeholders. Human review/approval is intentionally required before `verify` will execute against a target.
- **Presenter explanation:** M2 pins connections to validated loopback/safe URLs, enforces response-size and deadline limits, supports `env:<VAR>` secret references, and redacts sensitive data before writing `ExecutionTrace` records.
- **Module responsible:** M1 Safety (`validate_target_url`) & M2 Deterministic HTTP Runner (`src/featureguard/runner/`).
- **Verification status:** Option A **Previously verified**; Option B full CLI `verify` requires approved model & bindings (**Live Verification Required**).

---

## Step 5 — Deterministic Verdict Evaluation (M4)

Inspect the authoritative verdicts produced by the Independent Verification Oracle.

```powershell
# List and inspect persisted runs inside a project workspace
featureguard --project-path $DEMO runs list
featureguard --project-path $DEMO runs show demo_complete_01
```

- **Previously verified M4 verdicts on the Student Management examples (`test_examples_student_management.py`):**
  - **`student_management/complete`:**
    - `REQ-001` → `IMPLEMENTED`
    - `REQ-002` → `IMPLEMENTED`
    - `REQ-003` → `IMPLEMENTED`
    - `REQ-004` → `IMPLEMENTED`
  - **`student_management/intentionally_imperfect`:**
    - `REQ-001` (Auth) → `IMPLEMENTED`
    - `REQ-002` (Create & validate) → `PARTIALLY_IMPLEMENTED` (invalid payload returns `201` instead of `422`)
    - `REQ-003` (Delete student) → `PARTIALLY_IMPLEMENTED` (`DELETE` returns `204`, subsequent `GET` returns `200` instead of `404`)
    - `REQ-004` (Export transcript PDF) → `UNVERIFIED` (unbound/unimplemented)
- **Presenter explanation:** M4 is the **sole deterministic verdict authority**. It distinguishes `IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `MISSING`, and `UNVERIFIED` (`UNVERIFIED` does **not** mean `MISSING`). Static analysis, AI explanations, knowledge, and coverage never override M4.
- **Module responsible:** M4 Independent Verification Oracle (`src/featureguard/oracle/`).
- **Verification status:** Verdict mapping **Previously verified** via integration tests; CLI `runs show` requires a persisted run in `$DEMO` (**Live Verification Required**).

---

## Step 6 — Coverage & Evidence Analysis (M18 — Advisory)

Compute deterministic requirement-to-evidence coverage, assertion-strength distribution (`weak` / `moderate` / `strong`), evidence sufficiency, and coverage gaps.

```powershell
featureguard --project-path $DEMO coverage analyze --spec complete_spec --run demo_complete_01 --source .\examples\student_management\complete\app
# Machine-readable JSON output
featureguard --project-path $DEMO coverage analyze --spec complete_spec --run demo_complete_01 --source .\examples\student_management\complete\app --json
```

Optional flags verified in `coverage.py`:
- `--include-plan`: include advisory gap-filling plan
- `--use-memory`: attach advisory historical knowledge hints from M16/M17
- `--framework <csv>`: filter advisory knowledge by framework tags
- `--max-gaps <n>`: cap reported coverage gaps

- **Expected output:** Displays per-requirement `M4 VERDICT`, `M18 SUFFICIENCY`, assertion strength counts (`w=..., m=..., s=...`), `Assertion Metadata` status (`LOADED`, `UNAVAILABLE_NOT_PERSISTED`, or `REJECTED`), and classified coverage gaps.
- **Presenter explanation:** A passing test is only as trustworthy as its assertions. M18 separates **M4 verdict**, **assertion strength**, and **evidence sufficiency** without altering M4 verdicts.
- **Module responsible:** M18 Verification Coverage Engine (`src/featureguard/coverage/`, `CoverageService`).
- **Verification status:** Previously verified in M18/M19 E2E tests (`test_m18_coverage_e2e.py`, `test_m19_traceability_e2e.py`); re-run against `$DEMO` for fresh screenshots (**Live Verification Required**).

---

## Step 7 — Persistent Assertion Traceability (M19)

When `verify` persists a run, SpecTrace writes an immutable, digest-addressed sidecar file containing compact assertion metadata (without raw HTTP request/response bodies or secrets):

- Location pattern: `<project_root>/runs/<run_name>.assertion_meta.<sha256>.json` (referenced and SHA-256 verified from `RunRecord`).

To demonstrate cross-process persistence in a **fresh terminal session**:

```powershell
# Close/open a new PowerShell window, then re-run coverage analyze on the saved run
featureguard --project-path $DEMO coverage analyze --spec complete_spec --run demo_complete_01
```

- **Expected output:** `Assertion Metadata: LOADED` with preserved `weak` / `moderate` / `strong` assertion counts and identical M4 verdicts.
- **Integrity guarantee:** Tampered or mismatched sidecars fail closed (`REJECTED`) without modifying the original M4 verdict. Legacy runs without a sidecar report `UNAVAILABLE_NOT_PERSISTED` cleanly.
- **Module responsible:** M19 Persistent Verification Traceability (`src/featureguard/coverage/assertion_meta.py`, `VerificationService`).
- **Verification status:** Previously verified in fresh-process E2E test (`tests/integration/test_m19_traceability_e2e.py`).

---

## Step 8 — Report Export

Export sanitized, human-readable Markdown and machine-readable JSON reports inside the project workspace.

```powershell
featureguard --project-path $DEMO report export demo_complete_01 --format json
featureguard --project-path $DEMO report export demo_complete_01 --format markdown
```

- **Expected output:** Writes sanitized JSON and Markdown reports under `$DEMO` (no HTML/PDF native export).
- **Presenter explanation:** Exported reports preserve requirement traceability, M4 verdicts, and secret-safe summaries suitable for review or archiving.
- **Module responsible:** M8 Reporting (`src/featureguard/cli/commands/report.py`, `VerificationService`).
- **Verification status:** Supported and tested; **Live Verification Required** for `$DEMO` screenshots.

---

## Quick Demo Checklist (5-Minute Viva / Evaluation Flow)

1. Run `featureguard --version` and `featureguard doctor`.
2. *(Optional browser UI)* Launch the local dashboard:
   ```powershell
   featureguard dashboard --source-root complete=.\examples\student_management\complete\app --source-root imperfect=.\examples\student_management\intentionally_imperfect\app
   ```
   Open `http://127.0.0.1:8765` in a browser (press `Ctrl+C` in the terminal to stop).
3. Show `examples/student_management/intentionally_imperfect/requirements/requirements.txt`.
4. Run `featureguard code inspect` on both examples (explain M5 advisory role & `routes: 0` limitation).
5. Run `python -m pytest tests/integration/test_examples_student_management.py -v` (highlight `IMPLEMENTED` vs `PARTIALLY_IMPLEMENTED` vs `UNVERIFIED`).
6. Show M18/M19 coverage & traceability (`coverage analyze` output or `test_m19_traceability_e2e.py`).
7. Show exported Markdown/JSON report.
8. Clearly state current limitations (loopback-only dashboard, no native HTML/PDF export, M20 OpenAPI intelligence in progress).
