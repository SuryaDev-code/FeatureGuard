# SpecTrace M22 — M20 → M6 `ActionBinding` Draft Bridge Architecture

**Status:** Implemented (M22.0–M22.6)  
**Baseline:** `master` @ `2dcdd21`  
**Package Version:** `0.2.0rc1`

---

## 1. Purpose

Bridge explicitly approved **M20** OpenAPI contract import bundles (`ApprovedContractImportBundle`) into reviewable, non-executable **M6** `ActionBinding` draft JSON files (`approval_status = "pending_approval"`). The bridge eliminates manual `/TODO/<transition_id>` path/body authoring without auto-matching transitions, auto-approving bindings, executing HTTP requests, or weakening M2/M4 authority.

---

## 2. Flow

```mermaid
flowchart TD
  OAPI["Local OpenAPI 3.0 / 3.1 JSON"] --> CI["contract inspect --save-as"]
  CI --> DG["contract drafts generate"]
  DG --> CR["contract drafts review --confirm"]
  CR --> CIA["contract import-approved --confirm"]
  CIA --> MT["mapping template"]
  MT --> EDIT["Human fills mapped/unmapped + placeholders"]
  EDIT --> MR["mapping record --confirm (approvals/)"]
  MR --> EX["mapping export-drafts (pending_approval JSON)"]
  EX --> BI["bindings import (user-controlled)"]
  BI --> AP["Explicit human approval -> APPROVED"]
  AP --> M2["M2 run_sequence -> M4 Oracle verdict"]
```

---

## 3. Files

- **`src/featureguard/contracts/binding_bridge.py` (M22.1/M22.1b/M22.3b):** Immutable `MappingDecisionKind`, `MappingDecision`, `BindingMappingRecord`, canonical SHA-256 serialization/deserialization, strict `re.fullmatch` validation, placeholder/control-char/case-collision/secret guards.
- **`src/featureguard/services/binding_bridge_service.py` (M22.2/M22.2b/M22.3/M22.3b/M22.4):** `compute_transitions_sha256`, `BindingBridgeService` (`export_mapping_template`, `record_mapping`, `load_mapping`, `export_binding_drafts`), shared `_build_verified_template` and `_validate_mapping_decisions`.
- **`src/featureguard/cli/commands/mapping.py` (M22.5):** Thin CLI handlers calling only `BindingBridgeService`.
- **`src/featureguard/cli/parser.py`, `cli/commands/__init__.py`, `cli/main.py`:** Registration and wiring for `featureguard mapping`.
- **`src/featureguard/services/__init__.py`:** Lazy export of `BindingBridgeService`.
- **Supporting hardening:** `contracts/models.py` & `contracts/normalizer.py` (`apiKey` `location`), `contracts/import_bundle.py` & `contracts/synthesizer.py` (shared `FORBIDDEN_SECRET_KEYS`, `${ENV}` synthesis, approved-only `binding_templates`), `stateflow/compiler.py` (`/TODO/` and single-brace `{name}` blocking).

---

## 4. Verification Chain

Every bridge step fails closed before writing anything:

1. `load_import_bundle(...)` verifies bundle schema and `content_sha256`.
2. `check_import_staleness(..., contract_name=...)` must return `ContractImportStalenessStatus.CURRENT`.
3. Matching review record is located in `approvals/` by exact `content_sha256 == bundle.review_sha256`.
4. Draft set is reloaded and `build_import_bundle(...)` is rebuilt using stored `importer_id` and `imported_at`; rebuilt `content_sha256` must match stored bundle digest (detects forged bundles even with recomputed hash).
5. Candidate model must contain a `StateModel` with at least one transition; `transitions_sha256` hashes sorted `(transition_id, name, entity_name, requirement_id, claim_ref)`.
6. `record_mapping` requires `confirm=True`, strict duplicate-key-safe JSON parsing, exact match on every non-`decisions` field against the rebuilt template, complete/unique non-null decisions, valid `operation_id`, exact `payload_draft_id` selection when valid drafts exist, exact `path_params` key match, and placeholder-only checks on security-scheme-matching headers/queries (both locations checked for `apiKey` schemes).
7. `export_binding_drafts` re-verifies steps 1–6 (since hashes are unsigned), substitutes `{param}` cleanly, converts `${NAME}` under `FORBIDDEN_SECRET_KEYS` to `{{env:NAME}}`, converts `{{env:NAME}}` → `{{NAME}}` in sensitive headers with `env_refs`, checks conflicts with `extract_vars`, and writes `PENDING_APPROVAL` drafts only.

---

## 5. Safety Rules

- No network calls, no candidate application launch, no M2 execution inside M22.
- No writes into any `ArtifactCategory` directory for template or draft exports; no `--overwrite` flag on `mapping` CLI commands.
- `record_mapping` writes only `BindingMappingRecord` into `approvals/` with `overwrite=False`.
- No code path sets `BindingApprovalStatus.APPROVED` or writes into `bindings/`.
- Error messages never echo rejected secret values.
- M2 remains the sole execution authority; M4 remains the sole verdict authority.

---

## 6. CLI Walkthrough (`contract inspect` → `bindings import`)

Run in an initialized SpecTrace workspace (e.g. `.\workspace`) containing a saved candidate model (`cand`):

```powershell
# 1. Inspect, draft, review, and import an OpenAPI contract
featureguard --project-path .\workspace contract inspect --file .\openapi.json --save-as api_v1
featureguard --project-path .\workspace contract drafts generate api_v1 --save-as api_drafts
featureguard --project-path .\workspace contract drafts review api_drafts --export-template .\review_tmpl.json
# Edit review_tmpl.json: set every "unresolved" decision to "approve" or "reject"
featureguard --project-path .\workspace contract drafts review api_drafts --reviewer alice --decisions-file .\review_tmpl.json --save-as api_rev --confirm
featureguard --project-path .\workspace contract import-approved api_drafts --review api_rev --reviewer bob --save-as api_imp --confirm

# 2. Generate and fill the M22 binding mapping template
featureguard --project-path .\workspace mapping template --candidate cand --import api_imp --contract api_v1 --out .\map_tmpl.json
# Edit map_tmpl.json: set each decision to "mapped" (with operation_id, payload_draft_id, path_params, placeholders) or "unmapped"
featureguard --project-path .\workspace mapping record --candidate cand --import api_imp --contract api_v1 --file .\map_tmpl.json --reviewer alice --name map_rec --confirm
featureguard --project-path .\workspace mapping show map_rec

# 3. Export pending_approval ActionBinding drafts and import into bindings/
featureguard --project-path .\workspace mapping export-drafts --mapping map_rec --candidate cand --contract api_v1 --out .\bindings_draft.json
featureguard --project-path .\workspace bindings import --file .\bindings_draft.json --name bindings
# Explicitly review and change approval_status from "pending_approval" to "approved" before running featureguard verify
```

---

## 7. Known Limitations

1. **Unsigned SHA-256 hashes:** Consistently editing all artifacts together is not detected; bindings are approved by editing the JSON file; `reviewer_id` / `importer_id` are attribution metadata only, not cryptographic authentication.
2. **Allow/deny-list secret checks:** Secrets typed under unrelated header, query, or body property names, or as `path_params` literals matching `[A-Za-z0-9._~-]+`, are not detected automatically.
3. **M20 normalization gaps:** `normalizer.py` drops OpenAPI `operationId`, `links`, and AND/OR security requirement semantics (keeping scheme names only).
4. **Source file drift:** Modifying the original external OpenAPI file on disk is unnoticed until `contract inspect` is run again.
5. **No observe/setup generation:** `export_binding_drafts` emits `"initial_setup": None` and does not generate `state_observe_step`.
6. **Deferred variable validation:** A bare `{{name}}` placeholder with no matching `env_refs` or `extract_vars` source is only blocked at compile time (`stateflow/compiler.py`).
7. **Valid drafts only:** Only approved payload drafts with `category == "valid"` appear in `valid_payload_draft_ids` and can be selected in a mapping.
8. **Whole-artifact `bindings import`:** `featureguard bindings import` replaces the entire bindings artifact rather than merging individual transitions.
9. **Object-level enum passwords:** `_build_valid_value` returns `schema.enum_values[0]` before recursing into object properties, so an object-level `enum` containing a literal password still blocks M20 import.
10. **M20 SHA-256 trailing newline:** `contracts/models.py:81`, `contracts/review.py:52`, and `contracts/import_bundle.py:86` use `re.compile(r"^[0-9a-f]{64}$").match(...)`, which accepts a trailing newline (unlike M22.1b's `contracts/binding_bridge.py`, which uses `re.fullmatch`).
