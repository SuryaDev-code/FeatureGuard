# SpecTrace

**SpecTrace (`0.2.0rc1`) — Independent Verification for AI-Generated Software.**

> *"Don't just generate software. Independently verify what it actually does."*

*Note on technical identifiers:* The product is named **SpecTrace**. To maintain backward compatibility, the Python package, repository URL, and CLI entry point currently retain the original **`featureguard`** identifiers (`pip install`, `featureguard` CLI, `featureguard.json`).

---

## Overview

SpecTrace independently verifies whether an AI-generated REST application satisfies its original natural-language requirements. Expected behaviour is derived strictly from the user's requirements and validated human clarifications — never from candidate application source code, comments, or candidate-authored tests.

All core deterministic workflows run **100% locally** with free, open-source dependencies — no paid APIs, mandatory cloud services, or commercial subscriptions.

---

## Architecture (M1–M19 Complete; M20 In Progress)

- **M1 — Foundation & Safety:** Configuration precedence (`Settings`), SSRF/target-URL and DNS/IP safety validation (`validate_target_url`).
- **M2 — Deterministic HTTP Runner:** Connection-pinned HTTP sequence executor (`httpx`/`httpcore`), variable extraction/substitution, response/deadline limits, `env:<VAR>` secret references, and secret-safe `ExecutionTrace` redaction.
- **M3 — Requirement Intelligence:** Sectionization, grounded requirement extraction (`ExpectedBehaviourSpec`), provenance tracking (`EXPLICIT`, `INFERRED`, `UNSPECIFIED`, `CONFLICTING`, `CLARIFIED`), and immutable `ClarificationRecord` history.
- **M4 — Independent Verification Oracle:** **Sole deterministic verdict authority.** Evaluates runtime `ExecutionTrace`s against `OracleMapping`s and produces `VerificationReport`s (`IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `MISSING`, `UNVERIFIED`).
- **M5 — Static Code Intelligence:** Defensive AST and FastAPI/Flask route scanner providing strictly advisory traceability evidence (never executes candidate code).
- **M6 — StateFlow Intelligence & Unified Orchestration:** Typed `StateModel`, abstract-state simulation, dependency graph, bounded scenario generation, `STRICT_BUNDLE` compiler, and `run_verification_workflow` coordinator.
- **M7 — Hardened AI Integration:** Optional loopback-only `OllamaProvider` (`/api/chat` + `/api/tags`), AI-assisted StateFlow enrichment with SHA-256-bound human approval (`ModelApprovalRecord`), and read-only `VerificationExplanation`.
- **M8 — Productization & CLI:** Workspace persistence (`src/featureguard/project/`), framework-agnostic services (`src/featureguard/services/`), and the `featureguard` CLI (`src/featureguard/cli/`).
- **M9 — Packaging, DX & Candidate Profiles:** Distribution metadata, CI/CD workflows, runnable Student Management examples, `env:<VAR>` execution-boundary secrets, and secret-free `CandidateConfig` profiles.
- **M10 — Deep Code Intelligence (Advisory):** Deterministic codebase indexing, cross-module call graph, data-flow tracing, execution-path analysis, and requirement-to-code evidence mapping.
- **M11 — Intelligent Failure Diagnostics (Advisory):** Secret-safe `FailureCase` capture, deterministic fault localization, investigation workflow generation/export, fingerprinted reproduction approval prep, and M4 run comparison.
- **M16 — Experience & Knowledge Engine (Advisory):** Project-local and shared engineering knowledge, secret sanitization, deterministic extraction/retrieval, and human-gated promotion lifecycle.
- **M17 — Knowledge Validation & Confidence Engine (Advisory):** Immutable validation evidence overlay, deduplication, explainable confidence calibration, contradiction detection, and freshness/applicability checks.
- **M18 — Verification Coverage & Evidence-Sufficiency Engine (Advisory):** Deterministic assertion-strength classification (`WEAK`, `MODERATE`, `STRONG`), requirement-to-evidence coverage matrix, evidence-sufficiency assessment, and coverage-gap detection.
- **M19 — Persistent Verification Traceability:** Immutable, digest-addressed assertion metadata sidecars (`*.assertion_meta.json`) enabling fresh-process CLI M18 coverage reloads without persisting raw HTTP bodies or secrets.
- **M20 — OpenAPI Contract Intelligence *(in progress locally, excluded from committed `master` baseline)*:** Bounded JSON/YAML parsing, OpenAPI 3.0/3.1 normalization, and deterministic draft generation (`pending_approval`).

See [`docs/submission/architecture.md`](docs/submission/architecture.md) for the Mermaid architecture diagram and trust boundaries.

---

## Installation

### Prerequisites
- Python `>=3.13` (verified on Python `3.14.3`)
- Optional: local [Ollama](https://ollama.com/) server for live AI extraction/enrichment/explanation (not required for deterministic workflows)
- Optional: `PyYAML` if parsing YAML OpenAPI documents in the in-progress M20 package

### Install from Local Source

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
```

For development and running tests:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
```

Verify the installed CLI entry point:

```powershell
featureguard --version
featureguard --help
featureguard doctor
```

---

## Quick-Start Workflow

```powershell
# 1. Initialize a project workspace
featureguard init OrdersDemo --path .\OrdersDemo

# 2. Check runtime, workspace, and optional local Ollama readiness
featureguard --project-path .\OrdersDemo doctor --check-provider

# 3. Analyze requirements from a UTF-8 text file (requires local Ollama)
featureguard --project-path .\OrdersDemo requirements analyze --file .\reqs.txt

# 4. Inspect and resolve open ambiguities
featureguard --project-path .\OrdersDemo requirements show spec
featureguard --project-path .\OrdersDemo requirements review spec --overwrite

# 5. Generate an AI-enriched StateFlow candidate (unapproved) and inspect it
featureguard --project-path .\OrdersDemo model generate spec --ai
featureguard --project-path .\OrdersDemo model inspect candidate_model

# 6. Explicitly review every element and record human approval
featureguard --project-path .\OrdersDemo model approve candidate_model --reviewer alice

# 7. Import user-authored ActionBindings (no plaintext secrets)
featureguard --project-path .\OrdersDemo bindings import --file .\bindings.json

# 8. Execute controlled M2 verification & persist M4 RunRecord + M19 sidecar
featureguard --project-path .\OrdersDemo verify --target http://127.0.0.1:8000 --setup-authorized --run-id run-001

# 9. Inspect run, analyze M18 coverage, and export sanitized reports
featureguard --project-path .\OrdersDemo runs show run-001
featureguard --project-path .\OrdersDemo coverage analyze --spec spec --run run-001
featureguard --project-path .\OrdersDemo report export run-001 --format json
featureguard --project-path .\OrdersDemo report export run-001 --format markdown
```

---

## Reproducible Demonstration (Student Management Examples)

See [`docs/submission/demo_script.md`](docs/submission/demo_script.md) and [`examples/README.md`](examples/README.md) for the full step-by-step demonstration using:
- `examples/student_management/complete` (loopback `127.0.0.1:8001`)
- `examples/student_management/intentionally_imperfect` (loopback `127.0.0.1:8002`)

Quick verification commands:

```powershell
featureguard code inspect --source .\examples\student_management\complete\app
featureguard code inspect --source .\examples\student_management\intentionally_imperfect\app
python -m pytest tests/integration/test_examples_student_management.py -v
```

---

## CLI Reference

Global flags (before the subcommand):
- `--version`: Print the installed package version (`0.2.0rc1`) and exit.
- `--project-path <dir>`: Explicit project workspace path (falls back to `./featureguard.json` if present).
- `--json`: Emit machine-readable JSON output.

| Command | Purpose |
| :--- | :--- |
| `featureguard init <name> [--path <dir>] [--description <text>]` | Initialize a new project workspace without overwriting existing projects. |
| `featureguard project info \| validate` | Display metadata/config or validate workspace layout without auto-repair. |
| `featureguard doctor [--check-provider]` | Check Python runtime, schemas, workspace, config, and optional local Ollama health. |
| `featureguard requirements analyze \| list \| show \| review` | Extract, inspect, and clarify grounded `ExpectedBehaviourSpec` artifacts. |
| `featureguard model generate \| inspect \| approve` | Build deterministic or AI-enriched `StateModel` candidates and record SHA-256-bound human approval. |
| `featureguard bindings init \| import \| show` | Create unapproved templates, validate/import user-authored `ActionBinding`s, and inspect safely. |
| `featureguard candidate create \| list \| show \| set-env \| unset-env \| link-spec \| validate \| export \| import` | Manage secret-free `CandidateConfig` profiles using `env:<VAR>` references. |
| `featureguard verify [--target <url> \| --no-target] [--setup-authorized] [--explain]` | Execute Path C verification and persist `RunRecord` + M19 assertion metadata sidecar. |
| `featureguard runs list \| show <run_id>` | List and inspect persisted verification runs and M4 verdicts. |
| `featureguard report export <run_id> --format json\|markdown [--out <path>] [--overwrite]` | Export sanitized JSON or Markdown reports under the project workspace. |
| `featureguard config show \| init \| validate` | Manage global and project configuration precedence (secret-safe). |
| `featureguard code inspect \| trace \| evidence \| export \| analyze [--deep]` | Run advisory M5 shallow or M10 deep static Python code intelligence (no code execution). |
| `featureguard diagnose capture \| list \| show \| localize \| workflow \| prepare-reproduction \| compare` | Capture secret-safe `FailureCase`s, localize faults, export investigation workflows, prepare reproductions, and compare M4 runs. |
| `featureguard knowledge list \| search \| show \| candidates \| promote \| history \| revoke \| deprecate \| validate` | Manage advisory M16 project/shared knowledge and M17 validation overlays (never alters M4 verdicts). |
| `featureguard coverage analyze --spec <name> --run <id> [--source <dir>] [--include-plan] [--use-memory] [--framework <csv>] [--max-gaps <n>]` | Compute read-only M18 coverage matrix, assertion strengths, evidence sufficiency, and gaps (using M19 sidecars when present). |
| `featureguard dashboard [--port <port>] [--project-path <dir>] [--source-root ID=PATH]` | Launch the local loopback-only (`127.0.0.1:8765`) SpecTrace web dashboard in the foreground. |

### Exit Codes
- `0`: Success (`OK` / `pass` / `compiled_no_target` / healthy `doctor`).
- `1`: Verification failure / blocked workflow / general error.
- `2`: Invalid CLI usage, conflicting flags, or unconfirmed/invalid approval input.
- `3`: Missing/corrupted project, manifest, or persisted domain artifact.
- `4`: Provider health/execution error or filesystem permission error.

---

## Verification Verdicts (M4 Authority)

- **`IMPLEMENTED`:** All evaluated M4 assertions for the requirement passed against observed runtime HTTP responses (covers only tested scenarios).
- **`PARTIALLY_IMPLEMENTED`:** Some expected behaviour passed while at least one assertion failed or lacked sufficient evidence.
- **`MISSING`:** Executable runtime verification observed concrete M4 assertion failures indicating expected behaviour was not satisfied.
- **`UNVERIFIED`:** Insufficient evidence to determine implementation status (e.g., `--no-target`, unapproved bindings, ambiguous specs, or unreachable target). **`UNVERIFIED` does NOT mean `MISSING`.**

---

## Known Limitations (Honest Disclosure)

- **Local web dashboard:** Launch via `featureguard dashboard` (binds exclusively to `127.0.0.1:8765`; override port with `--port <port>`). No public-network server mode is exposed.
- **Report formats:** Only sanitized JSON and Markdown exports are supported natively (no built-in HTML/PDF export).
- **M5 route discovery on app factories:** FastAPI routes defined inside `create_app()` (including both Student Management examples) currently report `routes: 0` in `code inspect`, while still extracting files, schemas, dependencies, and symbols.
- **CLI reproduction boundary:** `diagnose prepare-reproduction` creates a fingerprinted approval request without sending HTTP requests; approved execution is currently available via `DiagnosticsService.execute_reproduction()` in Python.
- **Legacy technical names:** The Python package, repository, CLI entry point (`featureguard`), and manifest (`featureguard.json`) retain original identifiers.
- **Optional components:** Local Ollama (AI enrichment/explanation) and `PyYAML` (M20 YAML OpenAPI parsing) are optional and not bundled as mandatory runtime dependencies.
- **Static & advisory boundary:** M5/M10 static analysis, M7 explanations, M11 fault localization, M16/M17 knowledge, and M18 coverage never establish runtime pass/fail verdicts or override M4.
- **Schema vs. package version:** `featureguard --version` prints package version `0.2.0rc1`; project manifests also show `FEATUREGUARD_COMPAT_VERSION` (`0.1.0`) for workspace schema compatibility.

---

## Submission & Architecture Docs

- [`docs/submission/emergency_submission_checkpoint.md`](docs/submission/emergency_submission_checkpoint.md) — ESC-1 readiness tracker & freeze procedure
- [`docs/submission/demo_script.md`](docs/submission/demo_script.md) — Reproducible Student Management demonstration script
- [`docs/submission/architecture.md`](docs/submission/architecture.md) — Mermaid architecture diagram & trust boundaries
- [`docs/architecture/`](docs/architecture/) — Detailed M10, M11, M18, M19, M20, M21, and [M22](docs/architecture/m22_binding_bridge_architecture.md) specifications
- [`examples/README.md`](examples/README.md) — Student Management sample applications
