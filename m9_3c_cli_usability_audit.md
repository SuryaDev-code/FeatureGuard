# FeatureGuard M9.3C — CLI Usability, Errors, Help & Verdict Guidance Audit

**Date:** 2026-12-14  
**Scope:** Audit & Planning Only (No source, test, `README.md`, `pyproject.toml`, or workflow modifications)  
**Baseline:** M9.3A + M9.3B complete (`331 passed, 2 skipped, 175 subtests passed, 0 failures`)

---

## 1. Executive Summary

FeatureGuard's CLI (`src/featureguard/cli/`) already enforces clean architectural boundaries: every handler delegates to `src/featureguard/services/`, `OutputWriter` sanitizes terminal output and isolates `--json` mode, secrets are redacted, and M4 remains the sole verification authority.

However, a first-time developer encounters four recurring friction points:

1. **Opaque or Misleading Error Paths:** Several `ServiceValidationError` messages (e.g., invalid arguments vs missing project vs corrupted artifacts) map uniformly to `ExitCode.PROJECT_INVALID` (`3`), and raw Python exception names (`Filesystem error: OSError.`, `Unexpected error (TypeError).`) or terse domain errors lack recovery instructions.
2. **Sparse `--help` Text & Missing Prerequisites:** `parser.py` provides short one-line `help=` strings on subparsers, almost no `description=` / `epilog=` examples, and several flags (`--spec-name`, `--candidate-name`, `--approval-name`, `--overwrite`, `--allow-private-network`, `--setup-authorized`) lack help strings explaining defaults, prerequisites, or approval gates.
3. **Dead-End Success Outputs:** Aside from the new M9.3B template commands (`bindings init`, `model approve --export-template`, `requirements review --export-template`), most commands (`init`, `requirements analyze`, `requirements review` apply, `model generate`, `model approve`, `bindings import`, `verify`) stop after printing fields without state-aware next steps.
4. **Unexplained Verification Verdicts:** `verify`, `runs show`, and `report export` print raw enum values (`verdict=fail`, `status=unverified`, `status=partially_implemented`, `status=missing`, `status=implemented`) without explaining what each `ImplementationStatus` means, what evidence supports it, or why `UNVERIFIED` is distinct from `MISSING`.

---

## 2. Complete CLI Command Inventory

Inspected `src/featureguard/cli/parser.py`, `src/featureguard/cli/main.py`, and all 11 handler modules under `src/featureguard/cli/commands/` covering **21 concrete leaf commands/actions** across **11 command groups** (plus `--version` / `--help`).

| # | Command Syntax | Purpose | Required / Optional Args | Human Output / JSON Output | Error Conditions & Exit Codes | Guidance / Help Examples |
|---|---|---|---|---|---|---|
| 1 | `featureguard [--version] [--project-path DIR] [--json]` | Root entry, version, global flags | Opt: `--version`, `--project-path`, `--json` | Help text or version string | Missing command -> help + `2` (`INVALID_USAGE`) | No examples in root `--help`; no workflow overview |
| 2 | `featureguard init <name> [--path DIR] [--description TEXT]` | Create project workspace | Req: `name`; Opt: `--path`, `--description` | Heading + project fields / `{"status":"created", ...}` | Empty name/desc -> `2`; existing dir -> `2` (`INVALID_USAGE`) | No next-step guidance; no `--help` examples |
| 3 | `featureguard project info [--project-path DIR]` | Show project metadata, dirs, secret-safe config | Opt: `--project-path` | Fields + dir status + config / JSON object | Missing project -> `3` (`PROJECT_INVALID`); conflicting paths -> `2` | No `--help` examples |
| 4 | `featureguard project validate [--project-path DIR]` | Validate layout, manifest, config | Opt: `--project-path` | Issues list / `{"is_valid", ...}` | Invalid workspace -> `3` (`PROJECT_INVALID`) | No recovery steps for missing dirs/manifest |
| 5 | `featureguard doctor [--project-path DIR] [--check-provider]` | Runtime, project, config, optional Ollama check | Opt: `--project-path`, `--check-provider` | Check sections / `{"healthy", "checks", ...}` | Invalid project -> `3`; provider fail -> `4`; other -> `1` | Mentions `--check-provider`; no fix hints on Ollama fail |
| 6 | `featureguard requirements analyze [--file PATH] [--spec-name NAME] [--spec-id ID] [--model NAME] [--overwrite]` | Extract & ground requirements via LLM | Opt: `--file`, `--spec-name` (`spec`), `--spec-id`, `--model`, `--overwrite`, `--project-path` | Summary + requirement counts / JSON with `clarification_needed` | Missing/non-UTF8/empty file -> `2`; LLM failure -> `4`; validation -> `3` | Missing help strings on `--spec-name`, `--spec-id`, `--model`, `--overwrite`; no next step if ambiguities exist |
| 7 | `featureguard requirements list [--project-path DIR]` | List saved requirement specs | Opt: `--project-path` | Spec list / `{"specifications": [...]}` | Missing project -> `3` | No `--help` examples |
| 8 | `featureguard requirements show [<spec_name>] [--project-path DIR]` | Show requirements, provenance, ambiguities | Opt: `spec_name` (`spec`), `--project-path` | Detailed spec view / JSON object | Missing spec -> `3` | No hint to run `requirements review` when ambiguities exist |
| 9 | `featureguard requirements review [<spec_name>] [--answer-file JSON \| --export-template JSON] [--output-spec-name NAME] [--overwrite]` | Export clarification template or apply answers | Opt: `spec_name`, `--answer-file`, `--export-template`, `--output-spec-name`, `--overwrite`, `--project-path` | Interactive prompts or export/apply summary / JSON | Conflicting flags / invalid JSON / `--json` without `--answer-file` -> `2` | M9.3B added next step on `--export-template`; apply path lacks next step (`model generate`) |
| 10 | `featureguard model generate [<spec_name>] [--ai] [--candidate-name NAME] [--model NAME] [--overwrite]` | Build deterministic skeleton or AI-enriched candidate | Opt: `spec_name`, `--ai`, `--candidate-name` (`candidate_model`), `--model`, `--overwrite`, `--project-path` | Model summary + issues/gaps / JSON | Missing spec -> `3`; provider error -> `4` | Missing help on `--candidate-name`, `--model`, `--overwrite`; no next step pointing to `model inspect` / `model approve` |
| 11 | `featureguard model inspect [<candidate_name>] [--spec-name NAME] [--approval-name NAME]` | Inspect candidate elements, assessments, approval | Opt: `candidate_name` (`candidate_model`), `--spec-name`, `--approval-name`, `--project-path` | Elements + assessments + approval status / JSON | Missing candidate -> `3` | No `--help` examples; no next step when `awaiting_review` |
| 12 | `featureguard model approve [<candidate_name>] (--reviewer ID [--assessments-file JSON] \| --export-template JSON) [--spec-name NAME] [--approval-name NAME] [--notes TEXT] [--overwrite]` | Export `UNRESOLVED` template or record human review | Opt: `candidate_name`, `--reviewer`, `--assessments-file`, `--export-template`, `--spec-name`, `--approval-name`, `--notes`, `--overwrite` | Export summary or approval fingerprint / JSON | Missing `--reviewer` (when approving), invalid decisions, stale `candidate_id`/`candidate_version` -> `2` | M9.3B added next step on `--export-template`; approval path lacks next step (`bindings init` / `verify`) |
| 13 | `featureguard bindings init --candidate NAME --out FILE [--overwrite]` | Export unapproved `ActionBinding` template | Req: `--candidate`, `--out`; Opt: `--overwrite`, `--project-path` | Template summary (`pending_approval`) / JSON | Missing candidate -> `3`; existing file without `--overwrite` -> `3` (should be `2`?) | M9.3B includes next step (`bindings import`) |
| 14 | `featureguard bindings import --file JSON [--name NAME] [--overwrite]` | Validate & store user-authored `ActionBindings` | Req: `--file`; Opt: `--name` (`bindings`), `--overwrite`, `--project-path` | Binding count + setup count / JSON | Missing/invalid JSON -> `2`; schema/secret error -> `3` | Missing help on `--file`, `--name`, `--overwrite`; no warning/guidance when imported bindings are `pending_approval` |
| 15 | `featureguard bindings show [<bindings_name>]` | Display persisted bindings & setup (secret-safe) | Opt: `bindings_name` (`bindings`), `--project-path` | Per-binding status + setup summary / JSON | Missing bindings -> `3` | No guidance when bindings are `pending_approval` |
| 16 | `featureguard verify [--spec NAME] [--candidate NAME] [--approval NAME] [--bindings NAME \| --no-bindings] [--target URL \| --no-target] [--setup-authorized] [--allow-private-network] [--explain] [--model NAME] [--run-id ID] [--overwrite]` | Execute Path C end-to-end verification | Opt: all flags above (`spec`, `candidate_model`, `approval`, `bindings`, etc.) | Summary + M4 results + diagnostics + optional AI explanation / JSON | Missing target / conflicting target -> `2`; pass or `compiled_no_target` -> `0`; else -> `1`; missing artifacts -> `3`; provider err -> `4` | Missing help on most flags; no explanation of verdict meanings (`implemented`/`partially_implemented`/`missing`/`unverified`) and no hint to run `runs show` / `report export` |
| 17 | `featureguard runs list [--status STATUS] [--spec-id ID]` | List persisted verification runs | Opt: `--status`, `--spec-id`, `--project-path` | One-line run summaries / `{"runs": [...]}` | Missing project -> `3` | Missing help on `--status` and `--spec-id`; no hint to run `runs show <id>` |
| 18 | `featureguard runs show <run_id>` | Show run details, M4 verdict, diagnostics, explanation | Req: `run_id`; Opt: `--project-path` | Full run detail + reports / JSON | Missing run -> `3` | Raw `verdict=` / `status=` without verdict meaning explanation |
| 19 | `featureguard report export <run_id> --format json\|markdown [--out PATH] [--overwrite]` | Export sanitized JSON or Markdown report | Req: `run_id`, `--format`; Opt: `--out`, `--overwrite`, `--project-path` | Exported path / JSON | Invalid format -> `2`; path escape / existing file -> `3` | Missing help on `--out`, `--overwrite` |
| 20 | `featureguard config show [--project-path DIR]` | Show config paths, precedence, secret-safe effective values | Opt: `--project-path` | Locations + precedence + key/value table / JSON | Invalid config -> `3` | Clear; could mention `config init` when global config missing |
| 21 | `featureguard config init [--overwrite]` / `featureguard config validate [--project-path DIR]` | Create default global config / validate global & project config | `init`: `--overwrite`; `validate`: `--project-path` | Status + issues / JSON | Existing global config without `--overwrite` -> `2`; invalid config -> `1` or `3` | Clear; `config validate` on fail could suggest `config show` / fixing JSON |

---

## 3. Error Message Audit

| Command | Current Behavior | Problem | Proposed Behavior | Recovery Action | JSON Equivalent |
|---|---|---|---|---|---|
| Any workspace command | `No FeatureGuard project found in the current directory. Pass --project-path <dir>.` (`ExitCode.PROJECT_INVALID`) | Does not mention `featureguard init` for first-time users | `No FeatureGuard project found in '<cwd>' (missing featureguard.json).` | `Run 'featureguard init <name>' to create one, or pass --project-path <dir>.` | `{"error": "...", "hint": "...", "exit_code": 3}` |
| `verify` (no target) | `Target URL is required (pass --target <url> or --no-target).` (`2`) | Doesn't explain difference between `--target` and `--no-target`, or `target_base_url` in config | `No target application URL configured.` | `Pass --target http://127.0.0.1:<port> to run HTTP verification, --no-target to compile/check without executing, or set target_base_url in featureguard.json.` | `{"error": "...", "hint": "...", "exit_code": 2}` |
| `verify` (unapproved bindings) | Blocked status with `[stateflow:UNAPPROVED_ACTION_BINDING] ActionBinding for '...' has status 'pending_approval'; APPROVED is required.` (`1`) | Developer doesn't know how to approve bindings | Keep diagnostic, add clear summary recovery line | `Edit your bindings JSON (set real HTTP methods/paths and "approval_status": "approved") and re-import with 'featureguard bindings import --file <path> --overwrite'.` | Existing `diagnostics` + optional top-level `next_steps` |
| `verify` (missing/stale approval) | `ServiceApprovalError` / blocked diagnostic (`2` or `1`) | Doesn't always tell user which command re-establishes approval | Keep diagnostic; surface exact candidate/spec command | `Run 'featureguard model approve <candidate> --export-template assessments.json' then submit reviewed decisions with '--reviewer <id>'.` | Existing `diagnostics` + `hint` |
| `verify` (unsafe URL / DNS / connection / timeout) | `RunnerError` / `ServiceExecutionError` (`4` or diagnostic) | Network/SSRF blocks (`allow_private_network`, loopback) and target-unreachable errors can look like FeatureGuard crashes | Distinguish SSRF policy block vs target unreachable vs timeout | If private network blocked: `Pass --allow-private-network if targeting a trusted local/private host.`; if connection refused: `Verify the target app is running at <url>.` | `{"error": "...", "hint": "...", "exit_code": 4}` |
| `requirements analyze` / `model generate --ai` (Ollama unreachable) | `ServiceExecutionError` from `OllamaProvider` (`4`) | First-time user may not know Ollama must be running locally or how to check it | `Local LLM provider unavailable: <detail>.` | `Start Ollama locally (e.g. 'ollama serve') and run 'featureguard doctor --check-provider' to verify connectivity and model availability.` | `{"error": "...", "hint": "...", "exit_code": 4}` |
| `bindings init` / `model approve --export-template` / `requirements review --export-template` (existing file) | `Artifact '<name>' already exists and overwrite=False.` (`ExitCode.PROJECT_INVALID` = `3`) | Uses internal word `Artifact` for user-chosen `--out` file; maps to `3` (`PROJECT_INVALID`) instead of `2` (`INVALID_USAGE`), inconsistent with `already exists` mapping in `_map_service_error` | `Output file '<name>' already exists.` | `Pass --overwrite to replace it, or choose a different --out / --export-template path.` | `{"error": "...", "hint": "...", "exit_code": 2}` (or preserve `3` if scripts rely on it; note `_map_service_error` already maps `"already exists"` to `2`!) |
| `model approve` (missing candidate / stale template) | `Candidate model 'X' not found in project.` (`3`) / `Assessment template candidate_version 1 does not match candidate version 2.` (`2`) | Missing recovery command | Keep exact reason; add recovery command | Missing: `Run 'featureguard model generate --ai' first, or check names with 'featureguard project info'.` Stale: `Re-export a fresh template with 'featureguard model approve <cand> --export-template assessments.json --overwrite'.` | `{"error": "...", "hint": "...", ...}` |
| `main.py` fallback (`OSError` / `Exception`) | `Filesystem error: OSError.` / `Unexpected error (TypeError).` | Secret-safe (good), but zero recovery direction | Keep exception type sanitized; add workspace check hint | `Run 'featureguard doctor' to check workspace permissions and configuration.` | `{"error": "...", "hint": "...", "exit_code": ...}` |

*Note on `ExitCode` preservation:* All existing `ExitCode` enum values (`0..4`) remain unchanged. Adding an optional `"hint"` field in JSON error payloads (when available) is backward-compatible with consumers reading `"error"` and `"exit_code"`.

---

## 4. Help Text Audit

Inspecting `src/featureguard/cli/parser.py`:

1. **Root `featureguard --help`:**
   - Current description: `"FeatureGuard independent verification CLI."`
   - Missing: typical workflow sequence (`init -> requirements analyze -> requirements review -> model generate -> model approve -> bindings init/import -> verify -> report export`) and common examples.
2. **Missing `help=` descriptions on arguments:**
   - `requirements analyze`: `--project-path`, `--spec-name`, `--spec-id`, `--model`, `--overwrite` have **no** `help=` text.
   - `requirements review`: `--project-path`, `--answer-file`, `--output-spec-name`, `--overwrite` have **no** `help=` text.
   - `model generate`: `--project-path`, `--candidate-name`, `--model`, `--overwrite` have **no** `help=` text (and `--ai` doesn't state that AI proposals still require human approval via `model approve`).
   - `model inspect` / `model approve`: `--project-path`, `--spec-name`, `--approval-name`, `--assessments-file`, `--notes`, `--overwrite` have **no** `help=` text.
   - `bindings init` / `bindings import` / `bindings show`: `--project-path`, `--candidate`, `--out`, `--file`, `--name`, `--overwrite` have **no** `help=` text.
   - `verify`: 12 of 14 flags have **no** `help=` text (including critical safety flags `--setup-authorized`, `--allow-private-network`, `--no-target`, `--no-bindings`, `--explain`).
   - `runs list` / `runs show` / `report export`: `--status`, `--spec-id`, `--out`, `--overwrite`, `--project-path` have **no** `help=` text.
3. **Inconsistent / unclear terminology:**
   - `model generate` takes positional `spec_name` (default `spec`), whereas `verify` takes `--spec` (default `spec`).
   - `bindings import` uses `--name` (default `bindings`), whereas `verify` uses `--bindings` (default `bindings`).
   - `argparse.RawDescriptionHelpFormatter` is not used, so multi-line `epilog=` examples would collapse unless enabled.
4. **Proposed Improvement:**
   - Add concise `help=` strings (including defaults) for all undocumented options.
   - Use `formatter_class=argparse.RawDescriptionHelpFormatter` on the root parser and the 9 priority subcommands (`init`, `doctor`, `config`, `requirements`, `model`, `bindings`, `verify`, `report`, plus `runs`) to include 2–3 copy-pasteable `Examples:` and explicit prerequisite/approval notes in `epilog=`.

---

## 5. Contextual Next-Step Guidance Audit

| Command | Current Post-Success Output | Missing Guidance (State-Aware) | Proposed Next-Step Guidance |
|---|---|---|---|
| `init <name>` | Prints Project ID, Location, Versions | Developer doesn't know what comes next | `Next: Run 'featureguard doctor' or 'featureguard --project-path <path> requirements analyze --file <reqs.txt>'.` |
| `requirements analyze` | Prints Spec ID, counts, clarification count | Does not branch on `clarification_needed` | If `clarification_needed`: `Next: Run 'featureguard requirements review <spec> --export-template clarifications.json' to resolve open ambiguities.` Else: `Next: Run 'featureguard model generate <spec> --ai' to propose a StateFlow model.` |
| `requirements review` (apply) | Prints applied count & `clarification_needed` | No next step after resolving | If still `clarification_needed`: `Next: Review remaining ambiguities with 'featureguard requirements show <spec>'.` Else: `Next: Run 'featureguard model generate <spec> --ai'.` |
| `model generate` (`--ai` or deterministic) | Prints IDs, counts, gaps/issues | Does not tell user candidate is unapproved | `Next: Inspect with 'featureguard model inspect <cand>' and export an approval template with 'featureguard model approve <cand> --export-template assessments.json'.` |
| `model approve` (approval recorded) | Prints fingerprint & verification status | Does not guide to bindings or verify | If `is_valid`: `Next: Initialize HTTP bindings with 'featureguard bindings init --candidate <cand> --out bindings.json' (or run 'featureguard verify --no-target').` Else: `Next: Re-inspect candidate assessments before re-approving.` |
| `bindings import` | Prints binding count & setup flag | Does not warn if any imported binding is `pending_approval` | Count unapproved bindings: if `> 0`, warn `[WARN] N binding(s) remain 'pending_approval'; 'verify' requires 'approved' bindings.` Else: `Next: Run 'featureguard verify --target <url>'.` |
| `verify` | Prints summary, M4 results, diagnostics, explanation | Does not tell user how to inspect/export run or handle `blocked` | Always show: `Next: Inspect details with 'featureguard runs show <run_id>' or export with 'featureguard report export <run_id> --format markdown'.` (If blocked, point to the blocking step.) |

*JSON compatibility:* Include an optional `"next_steps": [...]` array (list of concise strings) only where structured guidance adds value without altering existing JSON keys.

---

## 6. Verification Verdict Explanation Audit

Inspected `src/featureguard/oracle/models.py` (`OracleVerdictKind`, `ImplementationStatus`), `src/featureguard/cli/commands/verify.py`, `src/featureguard/cli/commands/runs.py`, and `src/featureguard/services/report_service.py`.

Currently, `verify`, `runs show`, and `report export` print raw tokens like:
`REQ-001: verdict=fail, status=missing` or `status=unverified`.

| `ImplementationStatus` | What It Means | Supporting Evidence | What It Does **Not** Mean | Common Causes | What to Investigate Next |
|---|---|---|---|---|---|
| `IMPLEMENTED` (`implemented`) | Authoritative M4 assertions for this requirement all passed against observed runtime HTTP responses | Recorded `ExecutionTrace` + M4 `RequirementResult` (`verdict=pass`) | Does **not** prove untested edge cases or requirements outside the verified scenarios | All compiled target/setup assertions passed | Review exported report for coverage scope; no failure action needed |
| `PARTIALLY_IMPLEMENTED` (`partially_implemented`) | Some requirement assertions/scenarios passed, while at least one failed or lacked sufficient evidence | Mixed M4 assertion results across steps/scenarios | Does **not** mean the requirement is fully working or ready for release | Happy path passed, error/boundary or state-transition check failed or was unexecuted | Inspect failing vs unexecuted assertions in `runs show` / `report export` |
| `MISSING` (`missing`) | Executable verification ran and observed concrete assertion failures indicating expected behaviour was not satisfied | Failing M4 target assertions against live HTTP responses | Does **not** rely on M5 static code absence; only runtime M4 evidence produces `FAIL` | Wrong HTTP status, missing/incorrect response field, broken state transition | Check target app handler/route and failing assertion details in the report |
| `UNVERIFIED` (`unverified`) | FeatureGuard could not reach an authoritative pass/fail runtime conclusion | `INSUFFICIENT_EVIDENCE`, `BLOCKED_BY_SPEC`, `NOT_EVALUABLE`, `--no-target`, or blocked compilation | **Must NOT** be treated as `MISSING` (the feature may exist in the app, but was not verified) | `--no-target`, unapproved bindings/model, ambiguous spec, setup failure, connection error | Check `Diagnostics` in `runs show` to see what blocked execution |

**Audit Finding:** Neither CLI output (`verify.py`, `runs.py`) nor Markdown reports (`report_service.py`) currently include this legend or per-status explanation, making it easy for new developers to confuse `unverified` with `missing` or treat M7.5B AI explanations as authoritative. Adding a concise, static deterministic **Verdict Guide / Legend** section (strictly preserving M4 verdicts and M5/M7 non-authoritative disclaimers) in `verify`, `runs show`, and `report_service.render_run_markdown` will fix this without touching M4.

---

## 7. Architecture & Compatibility Findings

1. **Boundary Compliance:** `tests/unit/test_cli.py::test_cli_delegates_to_services_without_direct_engine_imports` enforces via AST inspection that `src/featureguard/cli/` never imports `requirements`, `stateflow`, `oracle`, `runner`, `code_intel`, `explainer`, `orchestrator`, or `project`. All M9.3C changes in `cli/` must continue to inspect only service return objects/dicts and `cli/errors.py`.
2. **Error Hint Delivery:** Raising `CLIError(message, exit_code)` currently supports only `message` and `exit_code`. Adding an optional `hint: str | None = None` attribute (default `None`) on `CLIError` lets `main.py` emit `"hint"` in JSON mode and `[INFO] Next: <hint>` (or `Hint: ...`) in text mode without breaking any existing `CLIError(msg, code)` callers or tests.
3. **Backward Compatibility:**
   - Do **not** change existing `ExitCode` integers (`0, 1, 2, 3, 4`).
   - Do **not** rename or remove existing JSON output keys.
   - Keep `--json` stdout strictly valid JSON (all human text/hints go through `OutputWriter` only when `not output.json_mode`, or into `stderr` on error in text mode).
   - Keep `report_service.render_run_markdown` deterministic and sanitized via `_safe_text`.

---

## 8. Prioritized Implementation Plan

### M9.3C.1 — Error Clarity & Recovery Guidance (Complexity: Medium)
- **Files:** `src/featureguard/cli/errors.py`, `src/featureguard/cli/main.py`, `src/featureguard/cli/commands/{project,requirements,model,bindings,verify}.py`, `src/featureguard/services/{model_service,requirement_service}.py` (only if wording clarity needed).
- **Approach:** Add optional `hint: str | None = None` to `CLIError`; enrich `_map_service_error` and key `CLIError` sites (missing workspace, missing target, missing/stale candidate, unapproved bindings, provider unavailable, existing output file) with actionable recovery hints; emit `hint` cleanly in text and `--json` error output.
- **Preserved Contracts:** Existing `ExitCode` values, secret redaction, `ServiceError` hierarchy.
- **Tests:** Extend `tests/unit/test_cli.py`, `tests/unit/test_cli_models.py`, `tests/unit/test_cli_templates.py` to assert recovery hints in both text and `--json` modes without breaking exit codes.
- **Risks:** Overly specific string matching in `_map_service_error` if service messages change; mitigate with clear, stable prefixes or helper mapping.
- **DoD:** Every priority error from Phase B produces a clear reason + recovery action in text and JSON modes.

### M9.3C.2 — CLI Help & Practical Examples (Complexity: Low–Medium)
- **Files:** `src/featureguard/cli/parser.py`.
- **Approach:** Add `help=` strings (with defaults) to all undocumented options; add `RawDescriptionHelpFormatter` + concise `description=` and `epilog=` examples/prerequisites/approval warnings to root `--help` and the 9 priority commands.
- **Preserved Contracts:** All argument names, `dest=`, defaults, and subcommand names remain identical.
- **Tests:** Add `--help` smoke/content assertions in `tests/unit/test_cli.py` verifying examples, defaults, and approval notes render cleanly.
- **Risks:** Wrapping/formatting differences across terminal widths; keep lines <= 88 chars.
- **DoD:** `featureguard --help` and all 9 priority commands include clear option help, prerequisites, and examples.

### M9.3C.3 — Contextual Next-Step Guidance (Complexity: Low–Medium)
- **Files:** `src/featureguard/cli/commands/{init,requirements,model,bindings,verify}.py`.
- **Approach:** Add concise, state-aware `Next:` lines after `init`, `requirements analyze`, `requirements review`, `model generate`, `model approve`, `bindings import` (including unapproved-binding warning), and `verify`, plus optional `next_steps` in JSON where appropriate.
- **Preserved Contracts:** Never suggest bypassing approval; never auto-execute; keep existing JSON keys intact.
- **Tests:** Assert state-dependent next-step text and JSON `next_steps` (e.g., ambiguous vs clear requirements, unapproved vs approved bindings).
- **Risks:** Noisy output in scripts; keep to 1–2 concise lines and keep `--json` valid.
- **DoD:** Every core workflow step points accurately to the valid next command based on actual returned state.

### M9.3C.4 — Verification Verdict Explanations (Complexity: Low)
- **Files:** `src/featureguard/cli/commands/{verify,runs}.py`, `src/featureguard/services/report_service.py`.
- **Approach:** Add a shared static verdict-meaning helper (in `services/` or `cli/output.py` without importing `oracle` in `cli/`) explaining `implemented`, `partially_implemented`, `missing`, and `unverified` (explicitly distinguishing `unverified` from `missing` and M5/M7 non-authoritative evidence from M4), rendered in `verify`, `runs show`, and Markdown reports (`report_service.render_run_markdown`).
- **Preserved Contracts:** Zero changes to M4 `oracle/` evaluation logic or verdict enums; AST boundary test in `test_cli.py` continues to pass.
- **Tests:** Verify `verify`, `runs show`, and `report export --format markdown` include accurate verdict explanations for `unverified` vs `missing` vs `partially_implemented` vs `implemented`.
- **Risks:** None to M4 authority since text is purely explanatory and static.
- **DoD:** Developers reading CLI output or exported Markdown reports can immediately distinguish all 4 verdicts and know what to investigate next.

---

## 9. Testing Strategy
- Keep `tests/unit/test_cli.py::test_cli_delegates_to_services_without_direct_engine_imports` as the architectural guardrail.
- Run targeted CLI/service tests (`test_cli.py`, `test_cli_config.py`, `test_cli_models.py`, `test_cli_requirements.py`, `test_cli_templates.py`, `test_services.py`) after each sub-milestone.
- Run the full suite with `C:\Users\write\AppData\Local\FeatureGuard\.venv\Scripts\python.exe -W error::DeprecationWarning -m pytest -q` and `git diff --check` before closing each sub-milestone.

---

## 10. Risks & Unresolved Questions
1. **`bindings init` / export overwrite exit code:** Currently `write_atomic_json_value` raises `ProjectStorageError("Artifact ... already exists and overwrite=False.")`, which `_map_service_error` maps to `ExitCode.INVALID_USAGE` (`2`) only when `"already exists"` is in the message (confirmed: `"already exists"` IS in the message, so it already maps to `2`!). Still, replacing `"Artifact"` with `"Output file"` for external `--out` / `--export-template` paths is cleaner.
2. **JSON `next_steps` / `hint` additions:** Confirm whether any external consumer rejects extra top-level keys in CLI `--json` responses (all internal tests use dict key lookups, so additive keys are safe).

---

## 11. Ruff Tooling Recommendation
- **Current state:** `pyproject.toml` configures `[tool.ruff]` (`E4, E7, E9, F, B`), and `.github/workflows/ci.yml` installs `ruff` separately in the `lint` job (`python -m pip install ruff` -> `ruff check src tests`), while `pyproject.toml` does not declare `ruff` in `optional-dependencies`.
- **Recommended clean setup (for a dedicated tooling change, separate from M9.3C):**
  1. Add a `[project.optional-dependencies]` `dev` extra (e.g., `dev = ["featureguard[test]", "ruff>=0.8"]` or `dev = ["pytest>=8.0", "httpx2>=2.18.1", "ruff>=0.8"]`) in `pyproject.toml` so local developers can run `pip install -e ".[dev]"`.
  2. Update `.github/workflows/ci.yml`'s `lint` job to install `.[dev]` (or pin the same `ruff` range) so local and CI lint environments match.
  3. Document `python -m ruff check src tests` in `CONTRIBUTING.md`.

---

## 12. Definition of M9.3C Completion
M9.3C is complete when:
1. All 4 sub-milestones (M9.3C.1–M9.3C.4) are implemented with zero M3/M4/M7 authority or approval-boundary changes.
2. AST boundary test (`test_cli_delegates_to_services_without_direct_engine_imports`) passes.
3. All new and existing tests pass under `pytest -W error::DeprecationWarning`.
4. `ruff check src tests` passes with 0 findings (once Ruff is available in CI/local dev) and `git diff --check` is clean.
5. `README.md` CLI reference reflects any updated help/examples.
