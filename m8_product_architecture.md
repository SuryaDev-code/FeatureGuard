# FeatureGuard M8.0 — Product Architecture & Design

**Status:** Design Only (M1–M7 complete; baseline uncommitted at `bab70e195612219870dfab926face78da7d45bc4` on `master`).

**Core Architectural Invariant:**

*LLM proposes. Deterministic validation checks. Human approval authorizes. Runner executes. Oracle judges. Explainer communicates.*

---

## 1. Product Vision

FeatureGuard enables an independent developer or QA engineer to verify whether an AI-generated or conventionally built REST application satisfies its original natural-language requirements—without trusting candidate source code, comments, or LLM guesses as ground truth.

The M8 productization layer wraps the completed M1–M7 verification engine in a cohesive developer workflow:

1. Create or open a FeatureGuard project workspace.
2. Provide and hash-pin original natural-language requirements.
3. Connect a user-started candidate REST application (validating target URLs via M1 `safety.py`).
4. Interpret requirements (M3 `analyze_requirements`) and inspect extracted claims/spans.
5. Resolve ambiguities and conflicting rules (`apply_clarifications`).
6. Generate a candidate typed `StateModel` (M7.3 `enrich_state_model`).
7. Inspect element provenance and `ElementSupportAssessment`s, modify/reject if needed, and explicitly approve (`create_approval_record(..., approved=True)`).
8. Configure `ActionBinding`s, `InitialStateSetup`, and explicit `setup_authorized` / execution limits.
9. Execute deterministic verification (`run_verification_workflow` -> M6 `STRICT_BUNDLE` -> M2 `run_sequence`).
10. Inspect authoritative M4 `VerificationReport` verdicts (`PASS` / `FAIL` / `INSUFFICIENT_EVIDENCE` / `BLOCKED_BY_SPEC` / `NOT_EVALUABLE`).
11. Optionally read M7.5B read-only `VerificationExplanation`s.
12. Persist run history and export sanitized reports (JSON, Markdown).

Every M1–M7 authority boundary remains strictly intact.

---

## 2. User Personas and Use Cases

| Persona | Primary Goal | Key Workflow Needs |
| :--- | :--- | :--- |
| **Independent Developer** | Verify an AI-scaffolded FastAPI/Flask service against a spec before shipping. | Fast CLI setup (`init`, `verify`), clear diff/approval prompts, readable Markdown/JSON reports, local Ollama support. |
| **QA / Verification Engineer** | Audit stateful multi-step interactions and maintain reproducible evidence across builds. | Deterministic run history, strict approval fingerprints, unambiguous `INSUFFICIENT_EVIDENCE` vs `FAIL` diagnostics. |
| **Security-Conscious Reviewer** | Ensure no credentials leak into project files, LLM prompts, or exported reports. | Keyring/env-handle secret separation, SSRF/path-traversal guards, offline-only local Ollama defaults. |

---

## 3. Interface Recommendation

### Comparison of Options

| Criterion | A. CLI-First | B. Local Web UI | C. Desktop App | D. CLI + Local Web UI |
| :--- | :--- | :--- | :--- | :--- |
| **Development Complexity** | **Low** (stdlib `argparse` or lightweight CLI) | Medium-High (API + frontend) | High (packaging, IPC, UI toolkit) | High for initial MVP |
| **Security** | **Highest** (no listening port, no CSRF/origin surface) | Medium (requires CSRF, loopback binding, auth token) | Medium (local IPC/WebView surface) | Medium (inherits web surface) |
| **User Experience** | Fast, scriptable, CI-ready | Rich visual inspection of graphs/diffs | Native OS feel | Best long-term UX |
| **Maintainability** | **High** (pure Python, minimal surface) | Medium (JS/HTML + Python) | Low (cross-platform UI quirks) | Medium-Low initially |
| **Python Ecosystem Fit** | **Excellent** (`pyproject.toml` `console_scripts`) | Good (FastAPI + Uvicorn already installed) | Fair | Good |
| **Packaging Complexity** | **Minimal** (pure Python wheel) | Low-Medium (static assets) | High (PyInstaller/Briefcase) | Medium |
| **Extensibility** | **High** (if backed by Application Services) | High | Medium | High |
| **Initial Release Suitability** | **Optimal** | Premature before service layer stabilizes | Over-engineered | Too large for MVP |

### Decision
**Adopt Option A (CLI-first) for the M8 MVP**, built strictly on top of a framework-agnostic **Application Service Layer** (`featureguard.services`). This delivers an immediate, CI-friendly, zero-port-exposure developer product while keeping Option D (an optional local loopback FastAPI review UI reusing `src/featureguard/api/app.py`) cleanly additive in a future milestone without duplicating any business logic.

---

## 4. Project Management Architecture

### Proposed Directory Structure

```text
<project-root>/
  featureguard.json              # Project manifest (schema_version, project_id, spec/model pointers, non-secret config)
  requirements/
    original.md                  # Immutable user-supplied requirements text (or .txt)
    spec_v1.json                 # Serialized ExpectedBehaviourSpec + hashes
    clarifications.json          # Persisted ClarificationRecord history
  models/
    cand_<id>_v1.json            # Serialized StateModelEnrichmentResult (model + assessments + gaps + metadata)
  approvals/
    approval_<id>_v1.json        # Serialized ModelApprovalRecord (bound to exact approval_fingerprint)
  bindings/
    action_bindings.json         # ActionBinding templates (NO plaintext secrets; use {{env:VAR}} or keyring refs)
    initial_setup.json           # InitialStateSetup (fixtures, setup_steps; setup_authorized stays explicit per run)
  runs/
    <workflow_id>/
      run_record.json            # Run summary, stage summaries, health summaries, M4 report, optional M7.5B explanation
  reports/
    <workflow_id>.json           # Exported sanitized JSON report
    <workflow_id>.md             # Exported sanitized Markdown report
  artifacts/                     # Optional advisory M5 code-intel summaries
```

### Security Rules for Project Storage
- **No plaintext credentials:** `featureguard.json`, `action_bindings.json`, and `runs/` must never store raw API keys, Bearer tokens, cookies, or passwords. Sensitive headers/fields use explicit secret references resolved only in-memory at execution time.
- **Untrusted project files:** Every loaded JSON file is schema-validated and deterministically re-checked (`validate_spec`, `validate_state_model`, `diagnose_approval_record`) before use.
- **Path containment:** All project-relative paths are resolved with `os.path.realpath` / containment checks against the project root, rejecting `..` traversal, symlinks escaping root, and Windows cloud-placeholder/reparse hazards (reusing M5 `scanner.py` lessons).
- **Safe exports & SSRF:** Exported reports pass through M7.5B `sanitize_evidence_text`; target URLs always pass M1 `validate_target_url`.

---

## 5. CLI Architecture

Entry point: `featureguard` (`[project.scripts]` in `pyproject.toml`, calling `featureguard.cli:main`). Every command delegates to `featureguard.services` and supports `--json` for machine-readable output.

| Command | Purpose | Required Args | Optional Args | Exit Codes |
| :--- | :--- | :--- | :--- | :--- |
| `featureguard init` | Initialize a new project directory | `--path` (default `.`) | `--name`, `--force` | `0` ok, `2` invalid input/exists |
| `featureguard project info` | Show project ID, schema version, active spec/model/approval status | — | `--project`, `--json` | `0` ok, `3` project invalid |
| `featureguard requirements analyze` | Run M3 `analyze_requirements` on requirements file | `--file` | `--project`, `--spec-id`, `--model`, `--json` | `0` ok, `4` provider/extraction fail |
| `featureguard requirements review` | Inspect claims, spans, ambiguities; interactively or via file apply `apply_clarifications` | — | `--project`, `--answer-file`, `--json` | `0` ok, `2` validation error |
| `featureguard model generate` | Run M7.3 `enrich_state_model` (`AWAITING_MODEL_REVIEW`) | — | `--project`, `--model`, `--json` | `0` ok, `4` enrichment failed |
| `featureguard model inspect` | Display entities, variables, transitions, provenance, assessments, gaps | `--candidate-id` (or latest) | `--project`, `--json` | `0` ok, `3` not found |
| `featureguard model approve` | Explicitly confirm assessments and write `ModelApprovalRecord` (`approved=True`) | `--candidate-id`, `--reviewer` | `--project`, `--confirm-all`, `--notes`, `--json` | `0` ok, `2` invalid/unconfirmed |
| `featureguard verify` | Run `run_verification_workflow` against target app | `--target-url` (or `--no-target`) | `--project`, `--setup-authorized`, `--explain`, `--json` | `0` PASS/compiled, `1` FAIL/blocked, `4` error |
| `featureguard runs list` | List persisted verification runs and M4 verdicts | — | `--project`, `--limit`, `--json` | `0` ok |
| `featureguard runs show` | Show detailed M4 report, stage summaries, and optional explanation for a run | `<workflow_id>` | `--project`, `--json` | `0` ok, `3` not found |
| `featureguard report export` | Export sanitized JSON or Markdown report | `<workflow_id>`, `--format json\|md`, `--out` | `--project` | `0` ok, `2` unsafe path |
| `featureguard doctor` | Check Python version, project integrity, and optional Ollama `SupportsHealthCheck` | — | `--project`, `--model`, `--json` | `0` healthy, `4` degraded |

---

## 6. Human Review Workflows

- **Requirement Review:** Displays each `AtomicRequirement` (`REQ-NNN`), `status` (`CLEAR`, `NEEDS_CLARIFICATION`, `CONFLICTING`), verbatim `SourceSpan` excerpt/line numbers, `ProvenanceKind` badges (`EXPLICIT`, `INFERRED`, `UNSPECIFIED`, `CONFLICTING`, `CLARIFIED`), and `AmbiguityFlag` questions. Answering an ambiguity calls M3 `apply_clarifications` and persists a new validated `ExpectedBehaviourSpec` + `ClarificationRecord`s without mutating `original.md`.
- **StateModel Review:** Displays `StateEntity`, `StateVariable`, `StateTransition` (preconditions, mutations, lifecycle effects, expected statuses/observations), `StateInvariant`, `EnrichmentGap`s, and per-element `ElementSupportAssessment`s. Reviewers can reject (`REJECTED`), edit (via `modify_candidate_model`, creating a new `candidate_id` and incremented `candidate_version`), or explicitly confirm all relevant elements (`HUMAN_CONFIRMED_SUPPORTED`) and call `create_approval_record(..., approved=True)`. Changing a displayed status in JSON never manufactures valid approval because `diagnose_approval_record` recomputes all SHA-256 digests and fingerprints.
- **Execution Configuration:** Users author/review `ActionBinding`s (explicitly setting `BindingOrigin.USER_EXPLICIT` and `BindingApprovalStatus.APPROVED` only after inspection), review `InitialStateSetup` steps, explicitly pass `--setup-authorized` (`setup_authorized=True`), configure `target_base_url` and `RunnerLimits`/`StateFlowLimits`, and preview the compiled `STRICT_BUNDLE` plan (`--no-target` -> `COMPILED_NO_TARGET`) before sending any HTTP traffic.

---

## 7. Configuration Architecture

Three precedence levels (highest wins):
1. **Per-run CLI/API overrides** (`--target-url`, `--model`, `--setup-authorized`, `--explain`, limit flags)
2. **Project configuration** (`featureguard.json`: `project_id`, `spec_id`, default `target_base_url`, project limits, `enable_explanation` default)
3. **Global user configuration** (`~/.config/featureguard/config.json` or `%APPDATA%\FeatureGuard\config.json` + `FEATUREGUARD_*` env vars via `Settings.from_env()`): default Ollama `base_url` (`127.0.0.1:11434`), default `model`, `timeout_s`, `log_level`, default `reports/` output dir.

- **Secrets:** Stored via OS keyring or explicit environment-variable references (`FEATUREGUARD_SECRET_*`), never in `featureguard.json` or global config files.
- **No cloud providers in M8:** `LLMConfig` remains local Ollama only (`allow_cloud_fallback=False`).

---

## 8. Persistence Architecture

### Storage Comparison

| Criterion | JSON Files + Structured Dirs | YAML Config | SQLite |
| :--- | :--- | :--- | :--- |
| **Simplicity** | **Highest** (stdlib `json`, zero new deps) | Medium (requires `PyYAML`) | Medium (DDL, connections, locks) |
| **Data Integrity** | High (atomic write-temp + `os.replace`, SHA-256 fingerprints) | Medium | High (ACID transactions) |
| **Queryability** | Good for MVP (<1000 runs) | Low | **Highest** |
| **Versioning & Diffs** | **Excellent** (human-readable, Git-friendly) | Excellent | Poor (binary blob) |
| **Concurrent Access** | Moderate (per-run dirs + advisory lockfile) | Low | **High** (WAL mode) |
| **Migration Complexity** | Low (`schema_version` field + explicit migrators) | Low | Medium (schema migrations) |
| **Backup & Recovery** | **Trivial** (copy directory) | Trivial | Easy |

### Decision
**Adopt structured directory-based JSON persistence** using Python's stdlib `json` (and `tomllib` if TOML global config is desired) with atomic write-then-replace (`tempfile` in target dir + `os.replace`) and explicit `schema_version` fields. No SQLite database or ORM is needed for the MVP; a repository interface in `featureguard.storage` allows swapping in SQLite later if multi-user concurrency or large run-querying demands it.

---

## 9. Reporting Architecture

- **Run History Record (`run_record.json`):** Stores `workflow_id`, `project_id`, `spec_id`, `spec_hashes`, `candidate_id`, `candidate_version`, `approval_fingerprint`, `provider_health_summaries`, `stage_summaries`, `execution_summary`, authoritative `VerificationReport`, optional read-only `ExplanationResult`, timestamps, and `schema_version`.
- **Authority Separation:** M4 `VerificationReport` (`overall_verdict`, `counts_by_verdict`, `requirement_results`) is persisted and rendered in its own authoritative section. M7.5B `VerificationExplanation` is stored and rendered separately with an explicit read-only disclaimer.
- **Export Formats (MVP):**
  - **JSON (`<workflow_id>.json`):** Machine-readable, deterministic, sanitized.
  - **Markdown (`<workflow_id>.md`):** Human-readable summary for PRs/docs; all untrusted strings escaped/sanitized via `sanitize_evidence_text`.
  - *(HTML and PDF exports are deferred post-MVP to avoid XSS/template-escaping and heavy PDF-rendering dependencies.)*

---

## 10. Application Service APIs (`featureguard.services`)

Layering: `CLI (featureguard.cli)` -> `Application Services (featureguard.services)` -> `Project/Persistence (featureguard.project, featureguard.storage)` + `orchestrator.run_verification_workflow` -> `M1–M7`.

Proposed public service functions/classes:
- `ProjectService`: `init_project(root, name)`, `load_project(root)`, `get_project_info(root)`
- `RequirementReviewService`: `analyze_project_requirements(root, file_path, provider, ...)`, `apply_project_clarifications(root, clarifications)`
- `ModelReviewService`: `generate_candidate_model(root, provider, ...)`, `inspect_candidate(root, candidate_id)`, `modify_candidate(root, candidate_id, modified_model)`, `approve_candidate(root, candidate_id, reviewer_id, confirmed_ids, notes)`
- `VerificationService`: `run_project_verification(root, *, target_url, setup_authorized, enable_explanation, ...)` (delegates directly to `run_verification_workflow`)
- `ReportService`: `list_runs(root)`, `get_run(root, workflow_id)`, `export_report(root, workflow_id, fmt, out_path)`
- `DoctorService`: `run_diagnostics(root, provider=None)`

---

## 11. Security Threat Model (M8 Productization)

| Threat | Mitigation |
| :--- | :--- |
| **Malicious project config** | Strict Pydantic/dataclass schema validation on load; reject unknown keys, invalid types, and non-loopback/unsafe URLs via `validate_target_url`. |
| **Path traversal** | Canonicalize all project-relative and export paths; enforce strict containment within project root (or explicit `--out` parent validation). |
| **Symlink attacks** | Reject symlinks/junctions escaping project root during project load and report export (reusing M5 containment principles). |
| **Credential leakage** | Forbid plaintext credentials in `featureguard.json` and `action_bindings.json`; resolve secrets in-memory only; sanitize exports via `sanitize_evidence_text`. |
| **Unsafe report export** | MVP exports JSON and Markdown only (no raw HTML/JS execution); escape Markdown control characters and sanitize evidence. |
| **Unauthorized approval** | Always re-run `diagnose_approval_record` on load/verify; never trust a `"status": "approved"` flag in JSON without valid `ModelApprovalRecord` fingerprint. |
| **Concurrent project modifications** | Atomic write-temp + `os.replace` per artifact file; advisory project lockfile during write operations. |
| **Corrupted persisted StateModels** | Re-run `validate_state_model(..., spec=spec)` on every load; fail closed if corrupted. |
| **Stale approvals** | Any change to `original.md`, `ExpectedBehaviourSpec`, `StateModel`, `ElementSupportAssessment`, or `StateFlowLimits` fails `diagnose_approval_record` (`STALE_MODEL_APPROVAL`). |
| **Malicious candidate app responses** | M2 bounded response reading + redaction; M7.5B untrusted-data framing + strict schema/verdict validation. |
| **Local web UI / CSRF / network exposure** | Deferred post-MVP; when added, must bind `127.0.0.1` only, require per-session CSRF/bearer token, and enforce strict CORS/Origin checks. |

---

## 12. M8 Milestone Roadmap Summary

1. **M8.1 — Project Workspace, Config & Persistence Foundation** (`featureguard.project`, `featureguard.storage`)
2. **M8.2 — Application Service Layer** (`featureguard.services`)
3. **M8.3 — CLI Foundation & Diagnostics (`init`, `project`, `doctor`)** (`featureguard.cli`)
4. **M8.4 — CLI Review Workflows (`requirements`, `model`, `bindings`)** (`featureguard.cli`)
5. **M8.5 — CLI Execution, Run History & Report Export (`verify`, `runs`, `report`)** (`featureguard.cli`)
6. **M8.6 — M8 Integration, Packaging & End-to-End Product Verification** (`pyproject.toml` entry point, E2E CLI tests)

*(Full per-milestone specifications are in `m8_implementation_roadmap.md`.)*

---

## 13. MVP Scope

- **Essential:** Project workspace init/load, JSON persistence, 3-level config, `ProjectService`/`RequirementReviewService`/`ModelReviewService`/`VerificationService`/`ReportService`/`DoctorService`, full CLI (`init`, `project info`, `requirements analyze/review`, `model generate/inspect/approve`, `verify`, `runs list/show`, `report export`, `doctor`), JSON + Markdown report export, `console_scripts` entry point.
- **Deferred (Post-MVP):** Optional local loopback FastAPI web review UI, HTML/PDF report export, SQLite run-history backend, interactive TUI.
- **Never in M8 MVP:** Cloud LLM providers, automatic cloud fallback, automatic `ActionBinding`/`StateModel` approval, candidate code execution, multi-tenant remote server hosting.
- **Minimum Supported Workflow:** `init` -> `requirements analyze` -> `model generate` -> `model approve` -> `verify` (against local REST app) -> `runs show` -> `report export` (JSON/Markdown).
- **Installation & Startup:** `pip install -e .` exposing `featureguard --help`.

---

## 14. Acceptance Criteria
1. All M1–M7 unit and integration tests continue passing with `-W error::DeprecationWarning`.
2. A developer can complete the full end-to-end workflow via CLI commands backed by `featureguard.services` and the real M1–M7 engine.
3. No plaintext secrets are stored in project config or exported reports; path traversal and symlink escapes fail closed.
4. Stale, missing, or tampered approvals are blocked before M6/M2 execution.

---

## 15. Open Architectural Decisions
1. **Interactive vs file-driven CLI review:** Confirm whether `requirements review` and `model approve` should support both interactive prompts (`--interactive`) and non-interactive flag/file inputs (`--answer-file`, `--confirm-all`) for CI/scriptability (recommended: support non-interactive flags first, with optional interactive prompt).
2. **Global config format:** Stdlib `tomllib` (`.toml`) vs `json` for global user configuration (both require zero new dependencies; JSON is uniform across all files, while TOML is more ergonomic for hand-edited global config).
