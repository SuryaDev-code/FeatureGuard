# FeatureGuard

**FeatureGuard (`0.2.0rc1`): An Independent AI-Powered Framework for Requirement Traceability, Adversarial Testing and Stateful Functional Verification of AI-Generated Software.**

## Overview

FeatureGuard independently verifies whether an AI-generated REST application satisfies its original natural-language requirements. Expected behaviour is derived strictly from the user's requirements and validated human clarifications — never from candidate application source code, comments, or candidate-authored tests.

## Architecture (M1–M11)

- **M1 — Foundation & Safety:** Configuration management (`Settings`), SSRF/target-URL and IP safety validation (`validate_target_url`).
- **M2 — Deterministic HTTP Runner:** Connection-pinned HTTP sequence executor (`httpx`/`httpcore`), variable extraction/substitution, response/deadline limits, and secret-safe `ExecutionTrace` redaction.
- **M3 — Requirement Intelligence:** Sectionization, grounded requirement extraction (`ExpectedBehaviourSpec`), provenance tracking (`EXPLICIT`, `INFERRED`, `UNSPECIFIED`, `CONFLICTING`, `CLARIFIED`), and immutable `ClarificationRecord` history.
- **M4 — Independent Verification Oracle:** Evaluates runtime `ExecutionTrace`s against `OracleMapping`s and produces authoritative `VerificationReport`s (`pass`, `fail`, `insufficient_evidence`, `blocked_by_spec`, `not_evaluable`).
- **M5 — Static Code Intelligence:** Defensive AST and FastAPI/Flask route scanner providing strictly advisory traceability evidence (never executes candidate code).
- **M6 — StateFlow Intelligence & Unified Orchestration:** Typed `StateModel`, abstract-state simulation, dependency graph, bounded scenario generation, `STRICT_BUNDLE` compiler, and `run_verification_workflow` coordinator.
- **M7 — Hardened AI Integration:** Bounded `OllamaProvider` (`/api/chat` + `/api/tags` `SupportsHealthCheck`), AI-assisted StateFlow enrichment with SHA-256-bound human approval (`ModelApprovalRecord`), and read-only M7.5B `VerificationExplanation`.
- **M8 — Productization & CLI:** Workspace persistence (`src/featureguard/project/`), framework-agnostic application services (`src/featureguard/services/`), and the `featureguard` CLI (`src/featureguard/cli/`).
- **M9 — Packaging, Developer Experience & Candidate Profiles:** Distribution metadata, CI/CD automation, advisory Code Intelligence CLI, runnable Student Management examples, execution-boundary secret references (`env:<VAR>`), and `CandidateConfig` profiles.
- **M10 — Deep Code Intelligence (Advisory):** Deterministic codebase indexing, cross-module call graph, data-flow tracing, execution-path analysis, and requirement-to-code evidence mapping. Strictly static and advisory; never establishes runtime behaviour.
- **M11 — Intelligent Failure Diagnostics (Advisory):** Secret-safe `FailureCase` capture, deterministic fault localization, investigation workflow generation/export, fingerprinted controlled reproduction requests, and M4 run comparison.

---

## Installation

### Prerequisites
- Python `>=3.13` (verified on Python `3.14.3`)
- Local [Ollama](https://ollama.com/) server if running live AI extraction/enrichment/explanation (optional for deterministic workflows)

### Install from Local Source or Wheel

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
```

For development and running the test suite (editable install with test dependencies):

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
```

Verify the installed entry point from any directory:

```powershell
featureguard --help
featureguard doctor
```

---

## Quick-Start Example (End-to-End)

```powershell
# 1. Initialize a project workspace
featureguard init OrdersDemo --path C:\Projects\OrdersDemo

# 2. Check runtime, workspace, and optional local Ollama readiness
featureguard --project-path C:\Projects\OrdersDemo doctor --check-provider

# 3. Analyze requirements from a UTF-8 text file
featureguard --project-path C:\Projects\OrdersDemo requirements analyze --file .\reqs.txt

# 4. Inspect and resolve open ambiguities interactively (or via --answer-file)
featureguard --project-path C:\Projects\OrdersDemo requirements show spec
featureguard --project-path C:\Projects\OrdersDemo requirements review spec --overwrite

# 5. Generate an AI-enriched StateFlow candidate (saved unapproved) and inspect it
featureguard --project-path C:\Projects\OrdersDemo model generate spec --ai
featureguard --project-path C:\Projects\OrdersDemo model inspect candidate_model

# 6. Explicitly review every element and record human approval
featureguard --project-path C:\Projects\OrdersDemo model approve candidate_model --reviewer alice

# 7. Import user-authored ActionBindings (and optional InitialStateSetup)
featureguard --project-path C:\Projects\OrdersDemo bindings import --file .\bindings.json

# 8. Execute verification against a target REST app (with optional --setup-authorized and --explain)
featureguard --project-path C:\Projects\OrdersDemo verify --target http://127.0.0.1:8000 --setup-authorized --explain --run-id run-001

# 9. Inspect run history and export sanitized reports
featureguard --project-path C:\Projects\OrdersDemo runs list
featureguard --project-path C:\Projects\OrdersDemo runs show run-001
featureguard --project-path C:\Projects\OrdersDemo report export run-001 --format json
featureguard --project-path C:\Projects\OrdersDemo report export run-001 --format markdown
```

---

## CLI Reference

Global flags (before the subcommand):
- `--version`: Print the installed FeatureGuard version and exit.
- `--project-path <dir>`: Explicit project workspace path (falls back to `featureguard.json` in the current working directory if present).
- `--json`: Emit machine-readable JSON output.

Registered commands:

| Command | Purpose |
| :--- | :--- |
| `featureguard init <name> [--path <dir>] [--description <text>]` | Initialize a new project workspace without overwriting existing projects. |
| `featureguard project info` | Display project metadata, required directory status, and non-secret configuration. |
| `featureguard project validate` | Validate project layout, manifest, and configuration without auto-repair. |
| `featureguard doctor [--check-provider]` | Check Python runtime, FeatureGuard schemas, workspace, config, and optional local Ollama health. |
| `featureguard requirements analyze [--file <path>] [--spec-name <name>] [--model <name>]` | Extract and ground requirements into a validated `ExpectedBehaviourSpec`. |
| `featureguard requirements list` | List saved requirement specifications and clarification status. |
| `featureguard requirements show [<spec_name>]` | Display requirements, provenance badges, invariants, ambiguities, and clarifications. |
| `featureguard requirements review [<spec_name>] [--answer-file <json> \| --export-template <json>] [--overwrite]` | Resolve open ambiguities, or export a pending clarification answer template without fabricating answers. |
| `featureguard model generate [<spec_name>] [--ai] [--candidate-name <name>] [--model <name>]` | Build deterministic `StateModel` skeleton or AI-enriched unapproved candidate. |
| `featureguard model inspect [<candidate_name>]` | Inspect candidate entities, variables, transitions, assessments, and approval state. |
| `featureguard model approve [<candidate_name>] (--reviewer <id> [--assessments-file <json>] \| --export-template <json>) [--overwrite]` | Perform explicit per-element review and persist `ModelApprovalRecord`, or export an unapproved `UNRESOLVED` assessment template. |
| `featureguard bindings init --candidate <name> --out <json> [--overwrite]` | Generate an unapproved (`pending_approval`) `ActionBinding` JSON template from a candidate model's transitions. |
| `featureguard bindings import --file <json> [--name <name>] [--overwrite]` | Strictly validate and store user-authored `ActionBinding`s and optional `InitialStateSetup`. |
| `featureguard bindings show [<name>]` | Display persisted bindings and setup metadata without exposing secrets. |
| `featureguard verify [--target <url> \| --no-target] [--setup-authorized] [--explain]` | Execute Path C verification and persist `RunRecord`. |
| `featureguard runs list [--status <status>] [--spec-id <id>]` | List persisted runs with strict deserialization. |
| `featureguard runs show <run_id>` | Display run metadata, M4 verdict, diagnostics, explanation, and available reports. |
| `featureguard report export <run_id> --format json\|markdown [--out <path>] [--overwrite]` | Export sanitized JSON or Markdown report under the project workspace. |
| `featureguard config show` | Display configuration locations, precedence, and secret-safe effective values. |
| `featureguard config init [--overwrite]` | Create a default global configuration file. |
| `featureguard config validate` | Validate global and optional project configuration. |
| `featureguard code inspect --source <dir> [--spec <name>] [--framework <fw>] [--limit <n>] [--save-as <name>] [--overwrite]` | Statically inspect candidate Python source code (routes, symbols, schemas, imports) as strictly advisory M5 evidence. |
| `featureguard code trace (--analysis <name> \| --source <dir>) [--unmapped-only]` | View advisory requirement-to-code traceability and unmapped requirements. |
| `featureguard code evidence <target_id> (--analysis <name> \| --source <dir>)` | Inspect bounded static evidence and source location for a route, symbol, or schema ID. |
| `featureguard code export --format json\|markdown --analysis <name> --out <file> [--overwrite]` | Export a persisted advisory Code Intelligence report to JSON or Markdown. |
| `featureguard code analyze --source <dir> [--deep] [--spec <name>] [--save-as <name>] [--format json\|markdown] [--out <file>] [--overwrite]` | Run shallow M5 analysis (default) or opt-in M10.2–M10.6 deep structural analysis (strictly advisory). |
| `featureguard diagnose capture <run-name> [--overwrite]` | Capture a secret-safe `FailureCase` from a persisted M4 verification run. |
| `featureguard diagnose list` | List persisted `FailureCase` IDs in the workspace. |
| `featureguard diagnose show <failure-case-id>` | Inspect a persisted `FailureCase` and its missing historical artifacts. |
| `featureguard diagnose localize <failure-case-id> [--source <dir>] [--spec <name>] [--overwrite]` | Generate a deterministic, advisory `FaultLocalizationReport`. |
| `featureguard diagnose workflow <failure-case-id> [--source <dir>] [--spec <name>] [--format json\|markdown] [--out <file>] [--overwrite]` | Generate and optionally export an evidence-linked developer investigation checklist. |
| `featureguard diagnose prepare-reproduction <failure-case-id> --target-url <url> [--methods GET,POST,...] [--candidate <name>] [--spec <name>]` | Prepare a fingerprinted reproduction approval request without executing HTTP requests. |
| `featureguard diagnose compare <failure-case-id> <original-run-name> <new-run-name> [--overwrite]` | Compare original and reproduced M4 verification reports without overriding M4 verdicts. |

### Exit Codes
- `0`: Success (`OK` / `pass` / `compiled_no_target` / healthy `doctor`).
- `1`: Verification failure / blocked workflow / general error.
- `2`: Invalid CLI usage, conflicting flags, or unconfirmed/invalid approval input.
- `3`: Missing/corrupted project, manifest, or persisted domain artifact.
- `4`: Provider health/execution error or filesystem permission error.

---

## Configuration & AI Provider Setup

Precedence (highest to lowest):
1. Explicit CLI flags (`--target`, `--model`, `--setup-authorized`, `--allow-private-network`).
2. Project manifest (`featureguard.json`).
3. Global user config (`%APPDATA%\FeatureGuard\config.json` on Windows, `~/.config/featureguard/config.json` on POSIX, or `FEATUREGUARD_GLOBAL_CONFIG=<path>`) and `FEATUREGUARD_*` environment variables.

### Local Ollama Provider
- Only local loopback endpoints (`127.0.0.1` or `::1`) are permitted (`allow_cloud_fallback=False`).
- Remote/cloud providers are not enabled in M8.
- Plaintext credentials (`api_key`, `token`, `Authorization: Bearer ...` without `{{var}}` placeholders) are rejected in `featureguard.json`, global config, and persisted `ActionBinding`s.

---

## Human Approval Workflow

1. AI-enriched StateFlow models start as unapproved (`AI_PROPOSED_UNREVIEWED`).
2. Template helpers (`requirements review --export-template`, `model approve --export-template`, and `bindings init`) only generate unapproved/unresolved starting points (`resolved: false`, `UNRESOLVED`, `pending_approval`) for human authoring; they never fabricate answers or auto-approve.
3. `featureguard model approve` requires an explicit `--reviewer` and a per-element decision (`confirm`, `reject`, or `unresolved`) for **every** `ElementSupportAssessment`.
4. `create_approval_record` binds a SHA-256 `approval_fingerprint` to the canonical `StateModel`, reconciled assessments, specification hashes, candidate ID/version, and resource limits.
5. Any subsequent modification to the candidate invalidates prior approvals; `featureguard verify` fails closed if approval is missing or stale.
6. Contextual CLI next-step guidance (`[NEXT]` / `[ATTENTION]` / `[BLOCKED]` and JSON `next_steps`) is strictly informational, reflects persisted state, never auto-executes commands, and never bypasses human approval or M4 verdicts.

---

## Security & Known Limitations

- **Source-Grounding vs. Semantic Entailment:** M3 `SourceSpan` validation verifies exact character/line offsets in normalized text; it does not prove semantic entailment, which is why human review is required before verification.
- **Reviewer Identity:** `reviewer_id` is audit metadata, not cryptographic authentication.
- **No Candidate Code Execution:** M5 static analysis never imports or executes candidate code.
- **No Plaintext Secrets:** `ActionBinding` headers containing sensitive keys must use `{{var}}` placeholders; runtime secret injection beyond extracted variables/placeholders is not persisted to disk.
- **Deterministic Model Persistence:** `featureguard model generate` without `--ai` builds and displays the deterministic `StateModel` skeleton without saving a separate candidate artifact (`models/` stores `StateModelEnrichmentResult` candidates).
- **Report Formats:** Only sanitized JSON and Markdown exports are supported (no HTML/PDF).
- **Static vs. Runtime Evidence:** M5/M10 static analysis and M11 fault localization are strictly advisory; they correlate source structure with requirements/failures and never establish runtime pass/fail behaviour. Only M4 evaluation of live M2 HTTP observations produces verification verdicts.
- **Reproduction Execution Boundary:** `featureguard diagnose prepare-reproduction` only creates a fingerprinted approval request and never sends HTTP requests. Approved controlled reproduction execution is currently available via `DiagnosticsService.execute_reproduction()` in Python, not through the CLI.
- **Package vs. Schema Compatibility Version:** `featureguard --version` reports the installed package version (`0.2.0rc1`). Project manifests and `init`/`project info`/`doctor` also display `FEATUREGUARD_COMPAT_VERSION` (`0.1.0`, JSON key `featureguard_version`), which is the workspace schema compatibility identifier, not the package release version.

---

## Verification Verdicts (M4 Authority)

FeatureGuard reports evidence from the M4 Independent Verification Oracle rather than claiming universal correctness:

- **`IMPLEMENTED`:** All evaluated M4 assertions for the requirement passed against observed runtime HTTP responses (covers only the tested scenarios).
- **`PARTIALLY_IMPLEMENTED`:** Some expected behavior passed runtime assertions while at least one assertion failed or lacked sufficient evidence.
- **`MISSING`:** Executable runtime verification observed concrete M4 assertion failures indicating expected behavior was not satisfied.
- **`UNVERIFIED`:** Available evidence is insufficient to determine whether the behavior is implemented (for example `--no-target`, unapproved bindings, ambiguous specifications, or unreachable targets). **`UNVERIFIED` does NOT mean `MISSING`.**
- **Advisory Evidence:** M5 static code intelligence is strictly advisory and does not establish runtime behavior; M7.5B AI explanations are non-authoritative and never override M4 verdicts.

## Runnable Examples

See [`examples/README.md`](examples/README.md) for self-contained Student Management REST API examples demonstrating static inspection, M2 HTTP execution, M4 Oracle verdicts, and automated integration tests.

## Environment-Variable Secret References

FeatureGuard's M2 runner supports execution-boundary environment references (`featureguard.runner.secrets`):

- **Syntax (Direct vs. Logical):** `SecretReference` uses canonical `env:<VAR_NAME>` syntax (validated against `^[A-Za-z_][A-Za-z0-9_]*$`, max 128 characters). Bindings may use direct `{{env:VAR_NAME}}` placeholders or logical `{{logical_name}}` placeholders declared via `ActionBinding.env_refs` / execution `env_refs`. Plaintext values are never stored in `ActionBinding`, `TestSequence`, or configuration artifacts.
- **Static Compilation vs. Runtime Resolution:** M6 `compile_scenarios` validates `env:` syntax, detects malformed/undeclared/ambiguous/conflicting declarations without reading `os.environ`, and records `required_env_refs`. Unused declared references are never resolved.
- **Resolution Precedence:** `ActionBinding.env_refs` overrides execution-level `env_refs`, which overrides `CandidateConfig.env_refs`, which overrides `GlobalUserConfig.secret_env_refs`.
- **Execution-Boundary Resolution & Isolation:** `Orchestrator` / `VerificationService` resolves only `bundle.required_env_refs` immediately before M2 HTTP execution via `SecretResolver` (single-key lookup; missing vs. empty values fail closed with `SECRET_RESOLUTION_FAILED` before any request is sent). Each run creates an isolated `ResolvedSecretMap` cleared in a `finally` block.
- **Redaction Guarantees & Limitations:** `run_sequence(..., runtime_secrets=...)` pre-registers exact, URL-encoded, and JSON-escaped secret forms with M2's redaction sets before any HTTP request executes, masking matches in request summaries, response bodies, extracted variables, and error messages. Short secrets (`< 4` characters) are masked at path/query/header delimiters and JSON leaf values, and free-form exception diagnostics that still contain a short secret are suppressed rather than leaked.
- **Memory Lifetime Limitation:** `ResolvedSecretMap` masks `repr`/`str`, blocks `pickle`/`copy`/serialization, and provides `clear()` to drop container references after execution; however, because Python `str` objects are immutable and allocator-managed, CPython cannot guarantee OS-level memory zeroization or in-memory encryption.

## Candidate Configuration Management

FeatureGuard supports multiple independently configured candidate profiles (`CandidateConfig`, stored in `candidates/<name>.json` inside the project root with deterministic SHA-256 `config_fingerprint` and zero plaintext secrets) without modifying candidate application source code. Configuration changes update `config_fingerprint` (recorded on `RunRecord`) without altering `ModelApprovalRecord` or bypassing `ActionBinding` approval:

```powershell
# Manage multiple Student Management candidates (from M9.5 examples)
featureguard candidate create student_complete --target http://127.0.0.1:8001 --spec spec --env api_token=env:FG_COMPLETE_TOKEN
featureguard candidate create student_imperfect --target http://127.0.0.1:8002 --spec spec --env api_token=env:FG_IMPERFECT_TOKEN
featureguard candidate list
featureguard candidate show student_complete
featureguard candidate set-env student_complete --env mode=env:FG_MODE --non-secret
featureguard candidate validate student_complete          # static validation only
featureguard candidate validate student_complete --check-env  # checks env vars without printing values
featureguard verify --candidate-config student_complete --setup-authorized
```
