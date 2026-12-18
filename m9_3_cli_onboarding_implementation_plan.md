# FeatureGuard — M9.3 Developer Onboarding & CLI Ergonomics Implementation Plan

**Status:** Design & Planning Only (zero code, test, config, or workflow changes made).  
**Repository:** `https://github.com/SuryaDev-code/FeatureGuard`  
**Committed Baseline:** `63c4c9f29ba2fe585cd07eea426dcb3af3870d4c` (`master`) + uncommitted M9.0–M9.2.1 work.

---

## 1. Current CLI Architecture and Command Inventory

FeatureGuard's CLI (`src/featureguard/cli/`) uses Python's standard-library `argparse` (`parser.py`), a testable `main(argv=None, ...) -> int` entry point (`main.py`), an `OutputWriter` (`output.py`) with `--json` support, and `ExitCode` (`0`, `1`, `2`, `3`, `4` in `errors.py`). It delegates exclusively to `src/featureguard/services/` (`ProjectService`, `RequirementReviewService`, `ModelReviewService`, `VerificationService`, `ReportService`, `DoctorService`) with zero direct engine imports (enforced by AST tests in `tests/unit/test_cli.py`).

### Verified Existing Commands (18 Total)
| Command | Handler | Service Used | Verified Behavior |
| :--- | :--- | :--- | :--- |
| `featureguard --help` | `argparse` | — | Prints global options (`--project-path`, `--json`) and 9 subcommand groups. |
| `featureguard init <name>` | `handle_init` | `ProjectService.create_project` | Creates workspace dirs + `featureguard.json`; rejects duplicates/blank names; displays `--description` (not persisted). |
| `featureguard project info` | `handle_project_info` | `ProjectService.open_project`, `get_project_info` | Shows project ID/name/schema/version, 7 dir statuses, and non-secret `ResolvedProjectConfig`. |
| `featureguard project validate` | `handle_project_validate` | `ProjectService.validate_project` | Validates manifest/layout/config without auto-repair; exits `3` on failure. |
| `featureguard doctor` | `handle_doctor` | `DoctorService.run_doctor` | Checks runtime, schemas, optional workspace, global config, and optional `--check-provider` (Ollama `/api/tags`). |
| `featureguard requirements analyze` | `handle_requirements_analyze` | `RequirementReviewService.analyze_requirements` | Reads `--file` or `stdin`, runs M3 extraction, persists spec + `_source`, prints hashes/ambiguities. |
| `featureguard requirements list` | `handle_requirements_list` | `RequirementReviewService.list_specs`, `load_spec` | Lists specs (filtering `_source`), shows requirement count, clarification status, and hash prefix. |
| `featureguard requirements show` | `handle_requirements_show` | `RequirementReviewService.load_spec` | Displays requirements, `ProvenanceKind` badges, invariants, ambiguities, and `ClarificationRecord`s. |
| `featureguard requirements review` | `handle_requirements_review` | `list_open_ambiguities`, `apply_clarification_dicts` | Resolves ambiguities interactively or via `--answer-file`, revalidates, and persists updated spec. |
| `featureguard model generate` | `handle_model_generate` | `build_deterministic_model` / `enrich_model` | Builds deterministic skeleton (display-only) or AI-enriched unapproved candidate (`AWAITING_REVIEW`). |
| `featureguard model inspect` | `handle_model_inspect` | `load_candidate`, `verify_approval` | Shows candidate version/parent/lifecycle, entities/vars/transitions/invariants, assessments, and approval validity. |
| `featureguard model approve` | `handle_model_approve` | `assess_candidate_elements` -> `approve_candidate` | Requires `--reviewer`; prompts per element (`c/r/u`) + `'yes'` or `--assessments-file`; writes `ModelApprovalRecord`. |
| `featureguard bindings import` | `handle_bindings_import` | `ModelReviewService.import_bindings_payload` | Strictly validates (`extra="forbid"`) and persists `ActionBinding`s + optional `InitialStateSetup`; rejects plaintext secrets. |
| `featureguard bindings show` | `handle_bindings_show` | `ModelReviewService.load_bindings` | Lists transitions, HTTP method/path, `origin`, `approval_status`, header key names (never values), and setup counts. |
| `featureguard verify` | `handle_verify` | `VerificationService.run_verification` | Runs M6.7 Path C (`enrichment_candidate` + `model_approval_record`); requires `--target` or `--no-target`; separates M4 verdict from M7.5B explanation. |
| `featureguard runs list` | `handle_runs_list` | `VerificationService.list_runs`, `load_run` | Strictly deserializes persisted runs, supports `--status` and `--spec-id` filters. |
| `featureguard runs show` | `handle_runs_show` | `load_run`, `ReportService.list_reports` | Displays metadata, M4 report, diagnostics, optional explanation, and matching report files. |
| `featureguard report export` | `handle_report_export` | `export_run_json`, `export_run_markdown` | Exports sanitized JSON or Markdown under project workspace (`--out` containment + `--overwrite` protection). |

---

## 2. First-Time Developer Journey Audit (Stages A–H)

| Stage | What Works Today | Friction / Usability Gaps |
| :--- | :--- | :--- |
| **A. Installation** | `pip install .` and `pip install -e ".[test]"` work; `requires-python >= 3.13` is clear; `featureguard.__version__` exists. | No `featureguard --version` CLI flag; `README.md` exists but no `featureguard quickstart` or runnable `examples/` yet. |
| **B. Project Init** | `featureguard init <name>` creates clean layout and refuses overwrites. | `--description` is accepted and printed once, not persisted; no default project discovery summary in `init` output showing next command. |
| **C. Configuration** | 3-level precedence (`Per-run > Project > Global + Settings.from_env`) and secret-key rejection work cleanly. | **No `featureguard config show / init / validate` commands.** New developers must manually create `%APPDATA%\FeatureGuard\config.json` (or `~/.config/featureguard/config.json`) to change `default_model` (`qwen2.5-coder:7b`) or `ollama_base_url`. |
| **D. Requirement Analysis** | File + interactive analysis, provenance badges, and ambiguity listing work. | Interactive `stdin` (`Ctrl+Z` + Enter on Windows) is awkward; `requirements review` requires users to know exact `target_field` names (`expected_outcomes`, `constraints`, etc.) or hand-author `--answer-file` JSON without a template generator. |
| **E. Model Review** | Per-element review (`c/r/u`) and SHA-256 fingerprint binding are rock-solid. | Users cannot generate an `--assessments-file` template; `ModelReviewService.modify_candidate` has **no CLI command** (`model modify` / `model reject`); `model approve` fails if any element is `reject`/`unresolved` without guiding the user to `model modify` or `requirements review`. |
| **F. ActionBindings** | `bindings import` strictly validates schemas and blocks plaintext credentials. | Hand-authoring the nested `{"action_bindings": {"schema_version": "1.0", "bindings": {...}}}` JSON from scratch is error-prone without `bindings init` / `--template`, and M5 `code_intel` is not exposed via CLI to draft `CODE_INTEL_SUGGESTED` bindings. |
| **G. Verification** | `verify` enforces URL/private-network/approval/`--setup-authorized` gates cleanly. | When `bindings` or `approval` is missing, error says `... not found in project.` without suggesting the exact next command (`featureguard bindings import ...` or `featureguard model approve ...`). |
| **H. Results & Reports** | M4 `AUTHORITATIVE VERIFICATION RESULTS` and M7.5B `AI-GENERATED EXPLANATION` are clearly separated; JSON/Markdown exports are sanitized. | `runs show` and `verify` could display a concise legend for `pass` / `fail` / `insufficient_evidence` / `not_evaluable` and hint `featureguard report export <run_id> --format markdown`. |

---

## 3. Current Configuration System and Limitations

- **Existing Precedence (`src/featureguard/project/config.py`):**
  1. Per-run CLI/API overrides (`--target`, `--model`, `--setup-authorized`, `--allow-private-network`).
  2. Project manifest (`featureguard.json`: `ProjectConfig`).
  3. Global user config (`FEATUREGUARD_GLOBAL_CONFIG` or platform default `%APPDATA%\FeatureGuard\config.json` / `~/.config/featureguard/config.json`) + `Settings.from_env()` (`FEATUREGUARD_APP_NAME`, `FEATUREGUARD_ENVIRONMENT`, `FEATUREGUARD_LOG_LEVEL`).
- **Limitations:**
  - Developers cannot inspect where a setting came from (global vs. project vs. env) via CLI.
  - `secret_env_refs` exists in `GlobalUserConfig` / `ResolvedProjectConfig`, **but** there is no CLI command to inspect or validate global config independently of an open project.
  - Plaintext secret rejection is enforced in `featureguard.json`, `global_config.json`, and `bindings.json` — any new `config` commands must preserve this identically.

---

## 4. CLI Error-Handling Audit

- **Strengths:** `_FeatureGuardArgumentParser` prevents raw `argparse` exits; `main.py` catches `CLIError`, `ServiceError`, `PermissionError`, `OSError`, and unexpected `Exception` without printing tracebacks or secret env values.
- **Usability Weaknesses:**
  1. **Missing `--version`:** `featureguard --version` currently raises `INVALID_USAGE` (`unrecognized arguments: --version`).
  2. **Missing Next-Step Hints:** `ServiceNotFoundError` for `spec`, `candidate_model`, `approval`, or `bindings` emits raw storage/service messages (e.g., `"Approval record 'approval' not found in project."`) without telling the user which command creates it.
  3. **Inconsistent `--help` Examples:** Subparsers lack `epilog` examples showing common flag combinations (e.g., `--project-path` before vs. after subcommands, `--answer-file` / `--assessments-file` usage).
  4. **Exit Code Ambiguity on `verify`:** Both `FAIL` (`overall_verdict == "fail"`) and `BLOCKED` / stale approval return `ExitCode.GENERAL_FAILURE (1)`, making it harder in scripts to distinguish a target app bug (`fail`) from an unexecuted/blocked run (`blocked` / `insufficient_evidence`) unless `--json` is parsed.

---

## 5. Model-Review Usability Audit

- **Must Preserve:** AI-enriched models start `AI_PROPOSED_UNREVIEWED`; `create_approval_record` requires `HUMAN_CONFIRMED_SUPPORTED` on every element; `verify` uses Path C only.
- **Gaps:**
  1. **Assessment Template Export (`model approve --export-template <file>`):** Currently, to use `--assessments-file`, a user must run `model inspect --json` and manually construct `{"entity:ENT-ORDER": "confirm", ...}`. Exporting a pre-populated template with `"unresolved"` (or `"PENDING_REVIEW"`) as default values lets a developer edit in an editor without ever auto-confirming!
  2. **Candidate Rejection (`model reject`):** Users cannot explicitly mark a candidate `REJECTED` via CLI (even though `CandidateLifecycleState.REJECTED` exists in `stateflow/enrichment.py`).
  3. **Candidate Modification (`model modify`):** `ModelReviewService.modify_candidate` exists, but has no CLI entry point for loading an edited model JSON and incrementing `candidate_version` (invalidating stale approvals).

---

## 6. ActionBinding Workflow Audit

- **Current State:** `featureguard bindings import --file <json>` + `bindings show` exist (added in M8.6).
- **Gaps:**
  1. **No Scaffold / Template Generator (`bindings init`):** Developers must manually write the exact envelope `{"action_bindings": {"schema_version": "1.0", "bindings": {...}}, "initial_setup": ...}`. A `featureguard bindings init --candidate <name> --out <file>` command can read transition IDs from the candidate `StateModel` and emit a valid **unapproved** (`origin: "user_explicit"`, `approval_status: "pending_approval"`) JSON skeleton with `path_template: "/TODO"`!
  2. **No Advisory Code-Intel Drafts:** M5 `code_intel` (`analyze_codebase`) can statically detect FastAPI/Flask routes, but isn't wired to suggest `CODE_INTEL_SUGGESTED` + `PENDING_APPROVAL` draft bindings for human review.

---

## 7. Verification and Reporting Usability Audit

- **Strengths:** `verify` sanitizes target URLs, isolates M4 results from M7.5B explanations, and `report export` enforces workspace path containment and `--overwrite`.
- **Gaps:**
  1. `verify` does not print a one-line next-step hint (`Run: featureguard report export <run_id> --format markdown`) in human-readable mode.
  2. `runs list` / `runs show` do not summarize assertion pass/fail counts per requirement inline in human-readable mode.

---

## 8. Proposed Command Improvements & New Commands

| Item | Exists Today? | Problem Solved | Files Likely Changed | Services Reused | Tests Needed |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`featureguard --version`** | No | Standard CLI version discovery | `cli/parser.py`, `cli/main.py` | `featureguard.__version__` | Unit test (`--version` exit `0`, matches `__version__`) |
| **`featureguard config show`** | No | Inspect global, project, and effective config + sources (secret-safe) | `cli/commands/config.py`, `cli/parser.py`, `cli/main.py` | `ProjectService.load_global_config`, `open_project` | Unit + JSON tests, secret-redaction check |
| **`featureguard config init`** | No | Initialize global `config.json` without hand-authoring JSON | `cli/commands/config.py`, `services/project_service.py` | `ProjectService` + `project/config.py` serializer | Unit test (creates valid config, refuses overwrite without `--overwrite`) |
| **`featureguard config validate`** | No | Validate global and/or project config syntax and URL/secret rules | `cli/commands/config.py`, `services/project_service.py` | `ProjectService.load_global_config`, `validate_project` | Unit test (valid & corrupted config) |
| **`bindings init --candidate <name> --out <file>`** | No | Generate unapproved `ActionBinding` skeleton from candidate transitions | `cli/commands/bindings.py`, `services/model_service.py` | `ModelReviewService.load_candidate` | Unit test (verifies `pending_approval`, never auto-approved) |
| **`model approve --export-template <file>`** | No | Export per-element assessment JSON pre-filled with `"unresolved"` | `cli/commands/model.py`, `services/model_service.py` | `ModelReviewService.load_candidate` | Unit test (verifies template defaults to `"unresolved"`, fails if imported unedited) |
| **`requirements review --export-template <file>`** | No | Export ambiguity answer template JSON for non-interactive review | `cli/commands/requirements.py` | `RequirementReviewService.list_open_ambiguities` | Unit test (template round-trip with `--answer-file`) |
| **`model reject <candidate_name>`** | No | Mark a candidate `REJECTED` via `ModelReviewService` | `cli/commands/model.py`, `services/model_service.py` | `ModelReviewService` -> `reject_candidate` / `create_approval_record(..., approved=False)` | Unit test (rejected candidate cannot pass `verify`) |
| **Actionable Error Hints & `--help` Epilogs** | Partial | Tell users the exact command to create missing `spec`/`approval`/`bindings` | `cli/main.py`, `cli/parser.py`, `cli/commands/*.py` | Existing services | Unit tests asserting helpful next-step messages |
| **Advisory `code-intel` Draft Bindings** | Backend only (`code_intel/`) | Suggest unapproved `CODE_INTEL_SUGGESTED` bindings from Python source | `services/code_intel_service.py`, `cli/commands/bindings.py` | `code_intel.pipeline.analyze_codebase` | Unit + integration tests (never auto-approved, never executes code) |

---

## 9. Example-Driven Onboarding Design

Mapping the 13-step walkthrough against today's implementation:
1. **Install FeatureGuard:** Supported (`pip install .`).
2. **Initialize project:** Supported (`featureguard init`).
3. **Configure Ollama:** **Gap** — needs `featureguard config init` & `config show`.
4. **Check provider health:** Supported (`featureguard doctor --check-provider`).
5. **Analyze sample requirements:** Supported (`requirements analyze --file ...`).
6. **Review requirements:** Supported (`requirements review`), improved by `--export-template`.
7. **Generate StateModel:** Supported (`model generate --ai`).
8. **Review & approve elements:** Supported (`model approve`), improved by `--export-template` and `model reject`.
9. **Import ActionBindings:** Supported (`bindings import`), improved by `bindings init`.
10. **Start candidate app:** External to FeatureGuard (documented in walkthrough/examples).
11. **Run verification:** Supported (`verify`).
12. **Inspect result:** Supported (`runs show`).
13. **Export report:** Supported (`report export`).

---

## 10. P0 / P1 / P2 Prioritization

- **P0 (Necessary for usable first-time experience):**
  1. `featureguard --version` flag.
  2. `featureguard config show`, `config init`, and `config validate`.
  3. `featureguard bindings init --candidate <name> --out <file>` (always `pending_approval`).
  4. `featureguard model approve --export-template <file>` (always `"unresolved"` default) & `requirements review --export-template <file>`.
  5. Actionable next-step error hints for missing `spec`, `candidate`, `approval`, `bindings`, and `--target`.
- **P1 (Significant usability improvements):**
  1. `featureguard model reject <candidate_name>`.
  2. `--help` usage examples (`epilog`) on root and subcommands.
  3. `verify` and `runs show` human-readable verdict legend + `report export` next-step hint.
  4. `init --description` persistence in `ProjectMetadata` (additive optional field, backward-compatible `"1.0"`).
- **P2 (Advanced convenience features):**
  1. `featureguard model modify` CLI workflow wrapping `ModelReviewService.modify_candidate`.
  2. Advisory M5 `code_intel` route-to-draft-binding suggestion (`CODE_INTEL_SUGGESTED` + `PENDING_APPROVAL`).
  3. Distinct exit code or summary indicator differentiating `verify` `FAIL` vs. `BLOCKED`/`INSUFFICIENT_EVIDENCE` (carefully preserving existing M8.5 exit-code contracts).

---

## 11. Proposed Implementation Sessions

- **M9.3A (P0 Config & CLI Basics):** `--version`, `config {show, init, validate}`, `--help` examples, actionable error hints + unit/integration tests.
- **M9.3B (P0 Scaffolding & Templates):** `bindings init`, `model approve --export-template`, `requirements review --export-template`, `model reject` + unit/integration tests.
- **M9.3C (P1/P2 Polish & Walkthrough):** Verdict legends, optional `description` persistence, and M9.3 E2E onboarding test (connecting seamlessly into M9.5 example apps).

---

## 12. Testing Strategy, Security Constraints & Acceptance Criteria

- **Testing Strategy:** Unit tests per new command (`test_cli_config.py`, extended `test_cli_bindings.py`, `test_cli_models.py`, `test_cli_requirements.py`) + E2E onboarding test (`test_cli_onboarding_e2e.py`) verifying zero direct engine imports in `cli/` (existing AST test in `test_cli.py`).
- **Security & Architectural Constraints:**
  - Preserve precedence: `Per-run > Project > Global + Settings.from_env`.
  - Templates must **never** pre-fill `"confirm"` or `"approved"` — always `"unresolved"` / `"pending_approval"`.
  - Never persist plaintext secrets in `config init` or `bindings init`.
  - Keep CLI-first architecture (no GUI, no SQLite, no plugins, no background workers, no new runtime dependencies).
- **Acceptance Criteria:**
  - A first-time developer can run `config init` -> `init` -> `doctor` -> `requirements analyze/review` -> `model generate/inspect/approve` -> `bindings init/import` -> `verify` -> `runs show` -> `report export` without hand-authoring JSON schemas from scratch.
  - All existing 324+ tests pass with `-W error::DeprecationWarning` and `ruff check src tests` passes with 0 findings.
