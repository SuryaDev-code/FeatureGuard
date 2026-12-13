# FeatureGuard M8 — Implementation Roadmap

This roadmap breaks M8 (Developer Experience & Productization) into six independently testable milestones (`M8.1`–`M8.6`), preserving all M1–M7 authority and security boundaries.

---

## Milestone M8.1 — Project Workspace, Config & Persistence Foundation

- **Objective:** Implement safe, deterministic project initialization, 3-level configuration resolution, and atomic JSON persistence.
- **Features:**
  - Create project directory layout (`featureguard.json`, `requirements/`, `models/`, `approvals/`, `bindings/`, `runs/`, `reports/`, `artifacts/`).
  - Implement 3-level configuration precedence (Global user config + `Settings.from_env()` < Project config < Per-run overrides).
  - Atomic JSON write-temp + `os.replace`, schema version validation, and strict path-containment / symlink-escape checks.
  - Serialization/deserialization for `ExpectedBehaviourSpec`, `StateModelEnrichmentResult`, `ModelApprovalRecord`, `ActionBinding` (secret-ref only), `InitialStateSetup`, and run records.
- **Modules & Files:**
  - `src/featureguard/project/__init__.py`, `models.py`, `config.py`, `storage.py`
  - `tests/unit/test_project_storage.py`
- **New Public Contracts:** `ProjectManifest`, `GlobalUserConfig`, `ResolvedConfig`, `ProjectStorageError`, `init_project_workspace`, `load_project_manifest`, `resolve_project_path`, `save_json_artifact`, `load_json_artifact`.
- **Dependencies:** Stdlib only (`json`, `os`, `pathlib`, `tempfile`, `dataclasses`, `pydantic` already present). Zero new packages.
- **Security Considerations:** Reject `..` path traversal and symlinks escaping project root; reject plaintext credentials in `featureguard.json` and `action_bindings.json`; validate `target_base_url` via M1 `validate_target_url`.
- **Unit Tests:** Manifest validation, 3-level config precedence, atomic write recovery, path-traversal/symlink rejection, plaintext-secret rejection, round-trip spec/model/approval serialization.
- **Integration Tests:** Initialize workspace in temporary directory, persist and reload artifacts across simulated restarts.
- **Acceptance Criteria:** Corrupted JSON, unknown schema versions, and unsafe paths fail closed with `ProjectStorageError`.
- **Out of Scope:** CLI commands, LLM calls, SQLite backend, local web UI.

---

## Milestone M8.2 — Application Service Layer

- **Objective:** Build framework-agnostic application services connecting M8 project storage to `orchestrator.py` and M1–M7 without duplicating domain logic.
- **Features:**
  - `ProjectService` (`init_project`, `get_project_info`).
  - `RequirementReviewService` (`analyze_project_requirements`, `apply_project_clarifications`).
  - `ModelReviewService` (`generate_candidate_model`, `inspect_candidate`, `modify_candidate`, `approve_candidate`).
  - `VerificationService` (`run_project_verification` delegating to `run_verification_workflow` and persisting `run_record.json`).
  - `ReportService` (`list_runs`, `get_run`, `export_report` in JSON and Markdown).
  - `DoctorService` (`run_diagnostics` checking Python, project integrity, and optional `SupportsHealthCheck`).
- **Modules & Files:**
  - `src/featureguard/services/__init__.py`, `project_service.py`, `review_service.py`, `verification_service.py`, `report_service.py`, `doctor_service.py`
  - `tests/unit/test_services.py`
- **New Public Contracts:** `ProjectService`, `RequirementReviewService`, `ModelReviewService`, `VerificationService`, `ReportService`, `DoctorService`, `RunRecord`, `DoctorReport`.
- **Dependencies:** Reuses `orchestrator.py`, M3, M7.3, M7.5B, and M8.1 `project/`. Zero new packages.
- **Security Considerations:** `ModelReviewService.approve_candidate` must call `create_approval_record(..., approved=True)`; `VerificationService` must pass `enrichment_candidate` + `model_approval_record` (never bypassing approval via raw `state_model`); `ReportService.export_report` must sanitize via `sanitize_evidence_text` and validate output path.
- **Unit Tests:** Service delegation with fake `LLMProvider`, clarification persistence, candidate rejection/modification/approval, stale approval rejection on verify, sanitized JSON/Markdown export.
- **Integration Tests:** Full service-layer lifecycle from `init_project` to `export_report` against a loopback HTTP test server.
- **Acceptance Criteria:** Zero business logic duplication; all M1–M7 gates enforced identically to `orchestrator.py`.
- **Out of Scope:** CLI argument parsing, FastAPI routes, HTML/PDF rendering.

---

## Milestone M8.3 — CLI Foundation & Diagnostics (`init`, `project`, `doctor`)

- **Objective:** Introduce the `featureguard` CLI entry point with workspace setup, inspection, and operational health diagnostics.
- **Features:**
  - `featureguard init`, `featureguard project info`, `featureguard doctor` with `--json` output and deterministic exit codes (`0`, `2`, `3`, `4`).
- **Modules & Files:**
  - `src/featureguard/cli/__init__.py`, `main.py`, `formatting.py`
  - `pyproject.toml` (`[project.scripts]` `featureguard = "featureguard.cli.main:main"`)
  - `tests/unit/test_cli_core.py`
- **New Public Contracts:** `featureguard` console script, `cli.main.main(argv=None) -> int`.
- **Dependencies:** Stdlib `argparse`. Zero new packages.
- **Security Considerations:** Never print raw credentials, env var secrets, or stack traces in normal CLI output.
- **Unit Tests:** Argument parsing, `--json` schema stability, exit codes on invalid paths / unhealthy Ollama mock.
- **Integration Tests:** Subprocess / `main([...])` execution for `init` -> `project info` -> `doctor`.
- **Acceptance Criteria:** `featureguard --help` works; `doctor` cleanly distinguishes unreachable Ollama, missing model, and healthy status.
- **Out of Scope:** Review, verify, and report export commands.

---

## Milestone M8.4 — CLI Review Workflows (`requirements`, `model`)

- **Objective:** Implement human-in-the-loop CLI commands for requirement extraction/clarification and StateModel generation/review/approval.
- **Features:**
  - `featureguard requirements analyze`, `featureguard requirements review`
  - `featureguard model generate`, `featureguard model inspect`, `featureguard model approve`
- **Modules & Files:**
  - `src/featureguard/cli/requirements_cmd.py`, `model_cmd.py`, `main.py`
  - `tests/unit/test_cli_review.py`
- **New Public Contracts:** CLI subcommands delegating to `RequirementReviewService` and `ModelReviewService`.
- **Dependencies:** M8.2, M8.3.
- **Security Considerations:** `model approve` requires explicit `--reviewer` and explicit confirmation (`--confirm-all` or interactive confirmation); never auto-approves on `model generate`.
- **Unit Tests:** Requirement analysis, ambiguity resolution via `--answer-file`, candidate inspection output, approval refusal when unconfirmed, JSON output mode.
- **Integration Tests:** Multi-step CLI flow from `requirements analyze` -> `requirements review` -> `model generate` -> `model inspect` -> `model approve`.
- **Acceptance Criteria:** Approved `ModelApprovalRecord` persisted and passes `diagnose_approval_record`.
- **Out of Scope:** `verify`, `runs`, `report` commands; local web UI.

---

## Milestone M8.5 — CLI Execution, Run History & Report Export (`verify`, `runs`, `report`)

- **Objective:** Complete the CLI workflow for verification execution, run history inspection, and sanitized JSON/Markdown report export.
- **Features:**
  - `featureguard verify` (with `--target-url` / `--no-target`, `--setup-authorized`, `--explain`)
  - `featureguard runs list`, `featureguard runs show`
  - `featureguard report export` (`--format json|md`, `--out`)
- **Modules & Files:**
  - `src/featureguard/cli/verify_cmd.py`, `runs_cmd.py`, `report_cmd.py`, `main.py`
  - `tests/unit/test_cli_verify_reports.py`
- **New Public Contracts:** CLI subcommands delegating to `VerificationService` and `ReportService`.
- **Dependencies:** M8.2–M8.4.
- **Security Considerations:** Explicit `--setup-authorized` flag required for setup steps; M4 `VerificationReport` displayed separately from read-only M7.5B explanation; Markdown export escapes/sanitizes untrusted candidate text.
- **Unit Tests:** Blocked-gate exit codes, `--no-target` (`COMPILED_NO_TARGET`), `runs list`/`show`, JSON/Markdown export content and secret redaction.
- **Integration Tests:** End-to-end CLI verification against a controlled loopback HTTP server (`PASS`, `FAIL`, `INSUFFICIENT_EVIDENCE`) with `--explain` and `report export`.
- **Acceptance Criteria:** Complete developer workflow executable end-to-end via CLI.
- **Out of Scope:** HTML/PDF export, local web UI, cloud providers.

---

## Milestone M8.6 — M8 Integration, Packaging & Product Verification

- **Objective:** Finalize packaging, documentation, and full end-to-end CLI + service regression verification.
- **Features:**
  - Verify `pip install -e .` / `featureguard` entry point, README quickstart, and complete M1–M8 regression suite under `-W error::DeprecationWarning`.
  - Security audit of M8 persistence, CLI, and report exports.
- **Modules & Files:**
  - `README.md`, `pyproject.toml`, `tests/integration/test_cli_e2e.py`
- **New Public Contracts:** Packaged `featureguard` CLI MVP.
- **Dependencies:** M8.1–M8.5.
- **Security Considerations:** Full audit of path containment, secret handling, approval integrity, and SSRF protections.
- **Unit Tests:** All M1–M8 unit tests.
- **Integration Tests:** `test_cli_e2e.py` exercising `init` -> `requirements analyze` -> `model generate` -> `model approve` -> `verify` -> `runs show` -> `report export` against a real loopback app.
- **Acceptance Criteria:** Zero failures across unit and integration suites with `-W error::DeprecationWarning`; clean `featureguard` CLI experience.
- **Out of Scope:** Local web review UI (deferred to post-MVP M9/optional extension), cloud providers, SQLite backend.
