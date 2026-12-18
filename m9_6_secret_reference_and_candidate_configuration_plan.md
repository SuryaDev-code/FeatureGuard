# FeatureGuard M9.6 — Secret-Reference Environment Binding & Candidate Configuration Plan

**Date:** 2026-12-18
**Git Baseline:** Branch `master`, HEAD `1104a95be9fad502537e31469e3bb083df67c79c`
**Mode:** Architecture & Readiness Audit (Design Only)

---

## 1. Existing Architecture Findings

1. **Binding & Setup Domain (`src/featureguard/stateflow/models.py`)**
   - `ActionBinding` (`transition_id`, `method`, `path_template`, `query_params`, `headers`, `body_template`, `extract_vars`, `state_observe_step`, `origin`, `approval_status`) and `SetupStepBinding` (`setup_step_id`, `method`, `path`, `headers`, `body`, `extract_vars`, `verification_checks`) are frozen dataclasses.
   - `ActionBinding` defaults safely to `origin=BindingOrigin.CODE_INTEL_SUGGESTED` and `approval_status=BindingApprovalStatus.PENDING_APPROVAL`.
   - `InitialStateSetup` holds `setup_id`, `initial_values`, `setup_steps`, and `observe_steps`.

2. **Binding Template Generation, Import, Approval & Compilation**
   - `ModelReviewService` (`src/featureguard/services/model_service.py`) generates starter binding templates (`PENDING_APPROVAL`), imports user-authored JSON (`import_bindings_payload`), and loads persisted bindings (`load_bindings`).
   - `src/featureguard/cli/commands/bindings.py` (`handle_bindings_import`, `show`, `init`) surfaces approval counts (`approved_count`, `pending_count`, `rejected_count`) and never auto-approves imported JSON.
   - `src/featureguard/stateflow/compiler.py` enforces `binding.approval_status is BindingApprovalStatus.APPROVED` before compiling scenarios into M2 `TestSequence`s and M4 `OracleMapping`s.
   - `_collect_placeholders` in `compiler.py` scans `path`, `headers`, and `body` for `{{var_name}}` (`[A-Za-z_][A-Za-z0-9_]*`). Any placeholder not produced by a prior `extract_vars` step blocks compilation.

3. **Project & Global Configuration (`src/featureguard/project/config.py`, `src/featureguard/project/models.py`)**
   - `_reject_secret_keys` blocks plaintext credential keys (`api_key`, `token`, `password`, `secret`, `authorization`, `bearer`, etc.) in `featureguard.json` and global config.
   - `GlobalUserConfig` and `ResolvedProjectConfig` already define `secret_env_refs: Mapping[str, str]`, validated as non-empty string key/value pairs, and displayed by `ProjectService` (`config show`). However, `secret_env_refs` is **not wired** into `VerificationService`, `OrchestrationRequest`, `compiler.py`, or `runner/executor.py`.

4. **Runner Variable Substitution & Redaction (`src/featureguard/runner/variables.py`, `src/featureguard/runner/executor.py`)**
   - `substitute_string` / `substitute_path` / `substitute_headers` / `substitute_body` replace `{{var_name}}` from a per-sequence `variables: dict[str, Any]` that starts empty in `run_sequence`.
   - `executor.py` maintains `sensitive_values: set[str]` and `short_sensitive_values: set[str]` populated from sensitive `extract_vars` keys/expressions, and masks them via `redact_headers`, `redact_body`, `_mask_known_secrets`, `_mask_short_secrets_in_path`, and `_safe_request_summary`.
   - M4 `oracle/models.py` and `oracle/evaluator.py` explicitly forbid `<REDACTED>` sentinels in assertions (`_contains_redacted_sentinel`).

5. **Candidate Model Identity & Approval (`src/featureguard/stateflow/enrichment.py`)**
   - Candidate `StateModelEnrichmentResult` carries `candidate_id`, `candidate_version`, `lifecycle_state`, and `element_assessments`.
   - `ModelApprovalRecord` binds `approval_fingerprint` (SHA-256 over canonical `StateModel` + canonical `ElementSupportAssessment`s) to `candidate_id`, `candidate_version`, and `lifecycle_state`.

---

## 2. Identified Gaps

1. **No Secret-Reference Syntax or Resolver:** Neither `ActionBinding`/`SetupStepBinding` nor `runner/variables.py` supports `env:VAR_NAME` (or `{{env:VAR_NAME}}`) syntax, nor is `GlobalUserConfig.secret_env_refs` resolved at execution time.
2. **Compiler Blocks External/Environment Placeholders:** `compiler.py` rejects any `{{...}}` placeholder not extracted by an earlier step, and `_PLACEHOLDER_RE` rejects `:`.
3. **No Execution-Boundary Secret Injection in `run_sequence`:** `run_sequence` initializes `variables = {}` with no mechanism to inject resolved environment secrets at execution time or register those pre-supplied secret values in `sensitive_values` / `short_sensitive_values`.
4. **No Candidate Configuration Abstraction:** FeatureGuard currently conflates "candidate" with `StateModelEnrichmentResult` (`candidate_model`) and lacks a dedicated, versioned **Candidate Configuration** artifact (binding a candidate identity, target URL / network policy overrides, spec association, and `env:` variable references) separate from candidate application source code.
5. **Traceback / Exception Leakage Risk:** Without a dedicated redacting error boundary, missing/malformed variable errors or HTTP client exceptions could echo resolved values if secrets are substituted into `TestStep` strings before execution.

---

## 3. Proposed Domain Model and Contracts

All new contracts live in `src/featureguard/` without breaking existing M1–M9.5 types:

1. **`SecretReference` (`src/featureguard/runner/secrets.py` or `project/secrets.py`)**
   - Frozen dataclass:
     - `raw_ref: str` (e.g., `"env:FEATUREGUARD_TEST_TOKEN"`)
     - `scheme: Literal["env"]`
     - `env_var_name: str` (validated against `^[A-Za-z_][A-Za-z0-9_]*$`, max length 128)
     - `is_secret: bool = True` (explicitly allows non-secret `env:` refs if configured via `non_secret_env_refs` or `secret=False` metadata, while defaulting to `True` for safety)
   - Validation helper `parse_secret_ref(value: str) -> SecretReference`: rejects empty names, whitespace, shell metacharacters (`$`, `;`, `|`, `&`, backticks), path separators, and unknown schemes.

2. **`ResolvedSecretMap` (ephemeral, in-memory only)**
   - Non-serializable runtime container (`__repr__` / `__str__` always mask values as `"<REDACTED>"`), mapping `ref_key -> secret_value` and exposing `.sensitive_values` (`set[str]`) + `.short_sensitive_values` (`set[str]`).
   - Never stored on `TestSequence`, `StepObservation`, `ExecutionTrace`, `RunRecord`, or `VerificationReport`.

3. **`CandidateConfig` (`src/featureguard/project/models.py` or `services/models.py`)**
   - Frozen dataclass persisted as a project artifact (`ArtifactCategory` or `candidates/<name>.json`, `schema_version="1.0"`):
     - `candidate_name: str`
     - `candidate_id: str | None = None` (optional link to `StateModelEnrichmentResult.candidate_id`)
     - `spec_name: str | None = None` (associated requirement spec artifact name)
     - `target_base_url: str | None = None` (validated via M1 `validate_target_url`)
     - `allow_loopback: bool | None = None`
     - `allow_private_network: bool | None = None`
     - `env_refs: Mapping[str, str]` (mapping logical placeholder name -> `"env:ENV_VAR_NAME"`, e.g. `{"api_token": "env:FEATUREGUARD_TEST_TOKEN"}`)
     - `non_secret_env_refs: tuple[str, ...] = ()` (logical keys explicitly declared non-secret by the user; everything else in `env_refs` is treated as secret)
     - `config_sha256: str` (deterministic digest of canonicalized `CandidateConfig`)
   - **Strict boundary:** `CandidateConfig` never stores plaintext secrets (`_reject_secret_keys` + rejecting values not matching `env:...` in `env_refs`) and never edits candidate application source files.

---

## 4. Secret-Reference Resolution Lifecycle

1. **Authoring (`bindings.json` / `CandidateConfig`):**
   - Users reference environment variables either via `{{env:VAR_NAME}}` in `ActionBinding` / `SetupStepBinding` headers, paths, query params, or bodies, OR via `{{logical_name}}` backed by `CandidateConfig.env_refs` / `GlobalUserConfig.secret_env_refs` (`"logical_name": "env:VAR_NAME"`).
   - Plaintext secret literals in `CandidateConfig` or `featureguard.json` continue to be rejected.
2. **Validation & Compilation (`compiler.py`):**
   - `compiler.py` validates `{{env:VAR_NAME}}` syntax and declared `env_refs` keys statically without reading `os.environ`.
   - Compiled `TestSequence` keeps `{{env:VAR_NAME}}` / `{{logical_name}}` placeholders intact. No secret value is ever embedded in `TestSequence`.
3. **Pre-Execution Resolution (`VerificationService` -> `run_sequence` boundary):**
   - Immediately before invoking M2 `run_sequence`, a `SecretResolver` resolves only the referenced `env:` variable names from an explicit `environ` mapping (defaulting to `os.environ` at the boundary).
   - **Missing or empty variable:** Raises `MissingSecretReferenceError` (or `ServiceValidationError`) naming *only* the missing `env:VAR_NAME` and recovery hint — never printing other environment variables.
   - **Malformed reference:** Fails deterministically before any HTTP request is sent.
4. **Execution & Lifetime in Memory (`runner/executor.py`):**
   - Resolved values are passed into `run_sequence(..., runtime_secrets=...)` in a local ephemeral dict scoped strictly to that `run_sequence` call.
   - Every resolved secret (unless explicitly marked non-secret) is immediately added to `sensitive_values` / `short_sensitive_values` before step 1 executes.
   - Resolved values are cleared when `run_sequence` returns and are never attached to `ExecutionTrace`, `RunRecord`, or `VerificationReport`.

---

## 5. Redaction Strategy

1. **Runner Boundary (`src/featureguard/runner/executor.py`)**
   - Register all resolved secret strings (and URL-encoded variants, e.g. `urllib.parse.quote` / `quote_plus`) in `sensitive_values` (length >= 4) or `short_sensitive_values` (length < 4, masked in path/query boundaries).
   - Apply `_mask_all_known_secrets` to:
     - `StepObservation.path` / request summaries (`_safe_request_summary`)
     - `StepObservation.request_headers` (`redact_headers` + value masking)
     - `StepObservation.response_headers` and `StepObservation.response_body` (`redact_body`)
     - `StepObservation.error` and `ExecutionTrace.abort_reason`
2. **Exception & Logging Hygiene**
   - Wrap HTTP transport errors and variable substitution errors in `run_sequence` with `_mask_all_known_secrets(str(exc), ...)` so httpx/urllib error messages containing URLs or headers never leak resolved secrets.
   - `ResolvedSecretMap.__repr__` / `__str__` return `"ResolvedSecretMap(<redacted>)"` so Python tracebacks or debug logs cannot dump secret values.
3. **CLI & Report Boundary**
   - CLI `--json` output, `RunRecord` serialization, Markdown/JSON reports (`ReportService`), and M7.5B explainer inputs only ever receive `ExecutionTrace` / `VerificationReport`, which already contain `<REDACTED>` sentinels.
   - Non-secret env vars explicitly listed in `non_secret_env_refs` are substituted at runtime without redaction, while still never being persisted back into `bindings` or `CandidateConfig`.

---

## 6. Candidate Configuration Workflow

"Candidate modification" in FeatureGuard means **controlled modification of FeatureGuard's candidate configuration artifact** — never editing candidate application source code:

1. `candidate create`: Create a named `CandidateConfig` in `.featureguard/` (associating optional `spec_name`, `target_base_url`, `allow_loopback`, `allow_private_network`, and `env_refs`).
2. `candidate set-env` / `candidate unset-env`: Add, update, or remove `logical_name=env:VAR_NAME` mappings (validating `env:` syntax and rejecting plaintext values).
3. `candidate link-spec`: Associate or update the `spec_name` for the candidate.
4. `candidate validate`: Verify `target_base_url` safety, `spec_name` existence, `env:` reference syntax, and optionally (`--check-env`) verify that referenced environment variables are currently set and non-empty without printing their values.
5. `candidate export` / `candidate import`: Export sanitized `CandidateConfig` JSON (containing only `env:` references, never resolved values) with atomic writes (`atomic_write_text`) and `--overwrite` protection, and import with strict schema validation and path-traversal/symlink checks.

---

## 7. Exact Proposed CLI Commands

```powershell
# Candidate configuration management
featureguard candidate create <name> [--spec <spec_name>] [--target <url>] [--allow-loopback] [--allow-private-network] [--env KEY=env:VAR ...] [--overwrite]
featureguard candidate show <name>
featureguard candidate list
featureguard candidate set-env <name> --env KEY=env:VAR [--non-secret]
featureguard candidate unset-env <name> --key KEY
featureguard candidate link-spec <name> --spec <spec_name>
featureguard candidate validate <name> [--check-env]
featureguard candidate export <name> --out <path> [--overwrite]
featureguard candidate import --file <path> [--name <name>] [--overwrite]

# Verification integration (optional --candidate flag, backward-compatible)
featureguard verify --candidate-config <name> [--target <url>] ...
```

- All commands support `--json` and `--project-path`, respect existing exit codes (`ExitCode.OK`, `INVALID_USAGE`, `VALIDATION_FAILED`, `NOT_FOUND`), and never print resolved secret values.

---

## 8. Approval and Fingerprint Invalidation Rules

1. **StateModel Approval (`ModelApprovalRecord`):**
   - `CandidateConfig` changes (`target_base_url`, `env_refs`, `spec_name`) do **not** alter `StateModel` semantics unless `spec_name` changes to a different spec (in which case `VerificationService` already rejects spec/candidate mismatch via `spec_id` / hashes).
2. **ActionBinding Approval (`BindingApprovalStatus`):**
   - Modifying `ActionBinding` templates (e.g., changing a header from a placeholder to `{{env:NEW_VAR}}`) via `bindings import` resets or requires explicit `"approval_status": "approved"` in the imported file; `CandidateConfig` env-ref updates alone do not auto-approve `ActionBinding`s.
   - If `CandidateConfig.config_sha256` changes between verification runs, `RunRecord` records `candidate_config_sha256` for auditability while M4 remains the sole verdict authority.

---

## 9. Security Threat Analysis

| Threat | Mitigation |
|---|---|
| **Secret leakage in CLI `--json` or stdout/stderr** | `CandidateConfig` and `ActionBinding` store only `env:VAR_NAME`; `ResolvedSecretMap` masks `__repr__`; CLI never echoes resolved values. |
| **Secret leakage in logs & tracebacks** | Resolve secrets only at `run_sequence` boundary; mask exception strings via `_mask_all_known_secrets` before recording `StepObservation.error` or `abort_reason`. |
| **Secret leakage in reports & persisted traces** | Register all resolved secrets (and URL-encoded forms) in `sensitive_values` / `short_sensitive_values`; never attach `ResolvedSecretMap` to `ExecutionTrace` or `RunRecord`. |
| **Accidental environment-variable inheritance** | Allowlist-only resolution: `SecretResolver` looks up *only* explicitly declared `env:VAR_NAME` keys, never enumerating or dumping `os.environ`. |
| **Cross-candidate or cross-run secret reuse** | Ephemeral `ResolvedSecretMap` is created per `VerificationService.run_verification` / `run_sequence` invocation and never cached in `ProjectConfig` or `variables` across runs. |
| **Symlink & path traversal in import/export** | Reuse `resolve_safe_path` / project artifact storage (`save_artifact`, `atomic_write_text`) and `--overwrite` guards. |
| **M2 URL/IP safety bypass** | `CandidateConfig.target_base_url` is validated by M1 `validate_target_url` and M2 `resolve_and_validate_target` (`allow_private_network=False` by default). |
| **Unauthorized candidate source modification** | Explicitly out of scope; FeatureGuard never edits candidate application files. |

---

## 10. Backward Compatibility Requirements

- Existing `ActionBinding`, `SetupStepBinding`, `TestSequence`, `ExecutionTrace`, `OracleMapping`, `VerificationReport`, and `RunRecord` JSON schemas (`schema_version="1.0"`) remain 100% backward-compatible (new fields optional with defaults).
- Existing `featureguard verify`, `featureguard bindings`, `featureguard config`, and `featureguard runs` CLI commands behave identically when `--candidate-config` and `env:` references are not used.
- `run_sequence(base_url, sequence, ...)` signature remains backward-compatible (new `runtime_secrets` keyword parameter defaults to `None`).
- Existing `GlobalUserConfig.secret_env_refs` continues to load/serialize identically.

---

## 11. Unit, Integration, and Security Test Plan

- **Unit Tests:**
  - `test_secret_references.py`: `parse_secret_ref` validation (valid `env:FOO_1`, empty/missing/malformed refs, shell injection chars, missing/empty env vars, non-secret flag, masked `__repr__`).
  - `test_runner_secret_redaction.py`: `run_sequence` with `runtime_secrets` masking in URLs, query params, request/response headers, JSON bodies, plain text bodies, URL-encoded values, and transport error messages.
  - `test_candidate_config_service.py`: CRUD, `env_refs` validation, `_reject_secret_keys`, `config_sha256` determinism, atomic export/import, overwrite protection, symlink/path-traversal rejection.
  - `test_compiler_env_refs.py`: `compile_scenario` accepting `{{env:VAR}}` and declared `env_refs` without resolving `os.environ` or embedding secrets in `TestSequence`.
- **Integration Tests:**
  - CLI `featureguard candidate ...` end-to-end JSON + text output tests verifying zero secret values in stdout/stderr/artifacts.
  - End-to-end verification run against a loopback HTTP server using `env:TEST_TOKEN` with `RunRecord` / Markdown / JSON report assertions confirming `<REDACTED>` everywhere.

---

## 12. Milestone Breakdown with Dependencies

1. **M9.6A — Secret Reference & Redaction Core:** `SecretReference`, `parse_secret_ref`, `SecretResolver`, `ResolvedSecretMap`, `runner/variables.py` + `runner/executor.py` `runtime_secrets` + exception masking + unit tests.
2. **M9.6B — Compiler & Orchestrator Integration:** `compiler.py` `env:` / `env_refs` support, `OrchestrationRequest` / `VerificationService` execution-boundary resolution + unit tests.
3. **M9.6C — Candidate Configuration Service & CLI:** `CandidateConfig`, `CandidateService`, `featureguard candidate` CLI commands, `--candidate-config` on `verify`, integration & security tests, and README/docs updates.

---

## 13. Acceptance Criteria

- Secret values never appear in `ActionBinding`, `CandidateConfig`, `TestSequence`, `ExecutionTrace`, `RunRecord`, CLI output, logs, or exported reports.
- Missing or empty `env:` references fail deterministically before HTTP execution with safe, actionable errors naming only the reference key.
- All existing M1–M9.5 tests and Ruff checks continue to pass without regressions.

---

## 14. Explicitly Deferred Functionality

- Cloud secret manager integrations (AWS Secrets Manager, HashiCorp Vault, GCP Secret Manager).
- Automated editing or patching of candidate application source code.
- Interactive TUI secret prompting or OS keyring integration.
