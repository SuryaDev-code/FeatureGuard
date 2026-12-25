# FeatureGuard M20.2 — OpenAPI 3.x Contract Intelligence Architecture

**Status:** Architecture Specification Only (No Implementation)  
**Baseline:** `master` @ `e4436146cf9bd00274dc85b00557b19f123189fd` (`e443614`)  
**Package Version:** `0.2.0rc1`  
**Core Dependencies Verified (`pyproject.toml`):** `fastapi`, `httpcore`, `httpx`, `pydantic`, `uvicorn` (no `PyYAML`, no `jsonschema`)

---

## 1. Objective & Conceptual Pipeline

Reduce manual FeatureGuard onboarding by ingesting **OpenAPI 3.0.x / 3.1.x** contracts into normalized, reviewable draft artifacts — **without** auto-approving bindings, weakening M4 authority, or adding mandatory dependencies.

```mermaid
flowchart TD
  A["OpenAPI Document (JSON; optional YAML via safe_load)"] --> B["Contract Parser (bounded, duplicate-key safe)"]
  B --> C["Internal $ref Resolver (bounded depth & cycle guard)"]
  C --> D["Normalized API Contract Model (immutable, schema v1.0)"]
  D --> E["Schema & Operation Analyzer (constraints, status codes, security)"]
  E --> F["Advisory Req-to-Operation Hints (optional M3/AI)"]
  E --> G["Draft ActionBindings (status: pending_approval)"]
  E --> H["Draft Oracle Assertions (M4 AssertionKind candidates)"]
  G --> I["Explicit Human Review & Approval Gate"]
  H --> I
  I --> J["Approved Verification Config (existing M2/M4/M6 pipeline)"]
```

**Hard Invariants:**
1. OpenAPI contracts describe *intended API structure*, **not** actual runtime behavior.
2. Every synthesized `ActionBinding` and `OracleAssertion` is a **draft** (`pending_approval`) until explicitly approved by a human.
3. M4 remains the sole deterministic verdict authority.
4. No arbitrary candidate code execution; no automatic remote `$ref` fetching.

---

## 2. OpenAPI 3.0.x / 3.1.x Support Matrix

| Feature | 3.0.x | 3.1.x | Deterministic Strategy |
|---|---|---|---|
| JSON input | Full | Full | Stdlib `json` + `_no_duplicate_keys_hook` + byte limit |
| YAML input | Optional | Optional | Use `yaml.safe_load` only if already installed; else fail with clear message (zero new deps) |
| Internal `$ref` (`#/components/...`) | Full | Full | Bounded recursive resolver (`max_ref_depth=16`, cycle detection -> `CIRCULAR_REF` node) |
| External file / remote `$ref` | Blocked by default | Blocked by default | Fail closed with explicit warning; never trigger hidden network/file reads |
| Nullable fields | `nullable: true` | `type: ["string", "null"]` | Normalize both into `nullable: bool` + `json_types: tuple[str, ...]` |
| Parameters (`path`, `query`, `header`, `cookie`) | Full | Full | Normalized `ContractParameter` with `required`, `constraints` |
| Request bodies & status responses | Full | Full | Normalized `ContractMediaSchema` keyed by content-type & status code |
| Security schemes (`bearer`, `apiKey`, `oauth2`) | Full | Full | Recorded as secret-ref names **only** (never embedding examples/tokens) |
| `oneOf` / `anyOf` / `allOf` | Partial | Partial | `allOf` merged deterministically when non-conflicting; `oneOf`/`anyOf` preserved as union metadata |

---

## 3. Framework Independence

| Stack | Contract Ingestion | Runtime HTTP Verification | Static Code Intel |
|---|---|---|---|
| FastAPI | Yes (OpenAPI 3.1) | Yes | Yes (M5/M10 AST) |
| Flask | Yes (when OpenAPI provided) | Yes | Yes (M5/M10 AST) |
| Django REST Framework | Yes (drf-spectacular) | Yes | No (Python AST only) |
| Express / NestJS | Yes (swagger/openapi) | Yes | No |
| Spring Boot | Yes (springdoc-openapi) | Yes | No |

OpenAPI ingestion decouples FeatureGuard's onboarding and draft assertion generation from any single backend language or framework.

---

## 4. Mapping to Existing FeatureGuard Components

| Existing Component | How OpenAPI Feeds It (Draft / Advisory Only) |
|---|---|
| **M3 (`requirements/`)** | Advisory matching between `AtomicRequirement` text/verbs and normalized `ContractOperation` (`method`, `path`, `operationId`, `summary`) |
| **M6 (`stateflow/`)** | Synthesizes draft `ActionBinding` templates (`pending_approval`, secret-ref placeholders for auth schemes) |
| **M2 (`runner/`)** | No runner changes required; uses existing HTTP methods (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`) and `SecretReference` placeholders |
| **M4 (`oracle/`)** | Drafts deterministic assertions using existing 12 `AssertionKind`s: `HTTP_STATUS`, `JSON_FIELD_TYPE`, `JSON_FIELD_EXISTS`, `NUMERIC_COMPARE`, `LIST_LENGTH`, `RESPONSE_HEADER_EQUALS` |
| **M18 (`coverage/`)** | Drafts negative/boundary candidates from `required`, `minimum`/`maximum`, `minLength`/`maxLength`, `enum` |
| **M19 (`assertion_meta.py`)** | Approved assertions automatically flow into M19 sidecar persistence with zero changes |

---

## 5. Security & Resource Limits

- **Zero unrestricted network access:** Remote OpenAPI URLs and external `$ref`s are **disabled by default**. Any future opt-in remote fetch must reuse `safety.py` + `PinnedNetworkBackend` (DNS rebinding & SSRF pinning).
- **Local file safety:** Reuse `project.storage` path containment, `os.lstat` symlink/junction rejection, and byte-size caps.
- **YAML safety:** Never call `yaml.load`; only `yaml.safe_load` when `PyYAML` is present.
- **Schema complexity bounds (`ContractLimits`):**
  - `max_bytes = 4 MiB`
  - `max_operations = 500`
  - `max_schemas = 500`
  - `max_ref_depth = 16`
  - `max_nesting_depth = 20`
  - Circular `$ref`s terminate deterministically with `is_circular=True` (never infinite recursion or exponential expansion).
- **Secret-bearing examples:** OpenAPI `example` / `examples` fields on sensitive keys (`authorization`, `password`, `token`, `api_key`, `secret`, `cookie`) are stripped/redacted during normalization and **never** copied into draft assertions or reports.

---

## 6. Internal Contract Model & Fingerprinting

```text
src/featureguard/contracts/
  __init__.py          # Public exports
  config.py            # ContractLimits
  models.py            # Immutable OpenAPIContract, ContractOperation, ContractParameter,
                       # ContractResponse, NormalizedSchema, ContractSecurityScheme, ContractIssue
  parser.py            # Bounded JSON (+ optional yaml.safe_load) & internal $ref resolver
  normalizer.py        # OpenAPI 3.0.x / 3.1.x → Normalized OpenAPIContract + SHA-256 fingerprint
  synthesizer.py       # Draft ActionBindings & draft OracleAssertions (always pending_approval)
```

- **Operation identity:** Deterministic `op_id = f"op-{sha256(method + '|' + normalized_path)[:12]}"` (independent of optional `operationId`).
- **Fingerprinting:** Canonical sorted JSON `content_sha256` over normalized operations, schemas, and security scheme names (excluding volatile descriptions/examples).
- **Version:** `CONTRACT_SCHEMA_VERSION = "1.0"`.

---

## 7. Intelligence Boundaries (Deterministic vs. AI)

- **Deterministic (primary):** Required fields, JSON types, numeric/string/list bounds, status codes, content-type headers, auth scheme detection, draft `ActionBinding` & `OracleAssertion` templates, duplicate/inconsistent response warnings.
- **Optional AI (advisory only):** Suggesting requirement-to-operation links when lexical matching fails. Always labeled advisory; never auto-approved; never overrides M4.

---

## 8. Implementation Milestone Breakdown (M20.3–M20.8)

| Milestone | Deliverables |
|---|---|
| **M20.3** | `contracts/config.py`, `contracts/models.py` — immutable normalized models, limits, schema v1.0, unit tests |
| **M20.4** | `contracts/parser.py` — bounded JSON parser (+ optional `safe_load`), duplicate-key check, internal `$ref` resolver with cycle & depth guards, adversarial tests |
| **M20.5** | `contracts/normalizer.py` — OpenAPI 3.0.x / 3.1.x normalization, secret-example stripping, deterministic `op_id` & `content_sha256` |
| **M20.6** | `contracts/synthesizer.py` — draft `ActionBindings` (`pending_approval`) + draft M4 `OracleAssertion` candidates (status/type/boundary/header) |
| **M20.7** | `ContractService` + CLI (`featureguard contract import|inspect|draft-bindings|draft-assertions`) |
| **M20.8** | End-to-end validation using real FastAPI Student Management OpenAPI JSON + mock Express/DRF OpenAPI 3.0 JSON, security tests, Ruff & final audit |

---

## 9. Unresolved Decisions & Trade-Offs

1. **YAML support:** Keep optional via runtime `yaml.safe_load` check (recommended, zero new deps) vs. adding `PyYAML` as an optional extra (`featureguard[yaml]`).
2. **Remote OpenAPI fetch:** Keep disabled in M20 (local files only) and defer SSRF-pinned remote fetch until requested.
3. **`oneOf`/`anyOf` synthesis:** Preserve structurally in `NormalizedSchema` without synthesizing speculative multi-branch assertions in M20.
4. **Stale OpenAPI risk:** Generated drafts must carry `contract_sha256` so M4/M18 can warn when the underlying contract changes.

---

## 10. Practical CLI Walkthrough (M20.7A–M20.7C)

All commands run offline through the existing SpecTrace CLI (`featureguard contract ...`) using an initialized workspace (`--project-path <workspace>`).

### 10.1 Inspect and Persist a Local OpenAPI Contract

```powershell
# Read, validate, normalize, and persist an OpenAPI 3.0.x or 3.1.x JSON file
featureguard --project-path .\workspace contract inspect --file .\openapi.json --save-as students_v1

# Optional YAML (requires optional PyYAML package installed)
featureguard --project-path .\workspace contract inspect --file .\openapi.yaml --format yaml --save-as students_v1

# List and inspect persisted contracts
featureguard --project-path .\workspace contract list
featureguard --project-path .\workspace contract show students_v1
```

### 10.2 Generate and Inspect Advisory Drafts

```powershell
# Synthesize unapproved payload/assertion drafts and binding templates
featureguard --project-path .\workspace contract drafts generate students_v1 --save-as students_drafts

# Optional resource bounds
featureguard --project-path .\workspace contract drafts generate students_v1 --save-as students_drafts --max-drafts-per-op 10 --max-total 100 --overwrite

# Inspect generated drafts (always advisory_only / pending_approval)
featureguard --project-path .\workspace contract drafts show students_drafts
```

### 10.3 Review Draft Decisions (Human-Gated)

```powershell
# 1. Export an unresolved template JSON file (never accepted as approval)
featureguard --project-path .\workspace contract drafts review students_drafts --export-template .\decisions.json

# 2. Edit decisions.json: replace every "unresolved" decision with explicit "approve" or "reject".

# 3. Record the immutable review record (requires explicit --reviewer and --confirm)
featureguard --project-path .\workspace contract drafts review students_drafts `
  --reviewer alice `
  --decisions-file .\decisions.json `
  --save-as students_review `
  --confirm
```

### 10.4 Export Approved Drafts Only

```powershell
# Writes an approved-only standalone JSON file; never auto-imports into bindings/
featureguard --project-path .\workspace contract export-bindings students_drafts `
  --review students_review `
  --out .\approved_bindings.json
```

### 10.5 Security & Limitations

- **Offline only:** Remote URLs and external `$ref`s are never fetched over the network.
- **No auto-approval or auto-import:** Unresolved drafts, missing `--confirm`, missing reviewer attribution, missing/duplicate/unknown/invalid decisions, tampered review records, and stale contract/draft-set SHA-256 fingerprints all fail closed.
- **Attribution, not authentication:** `--reviewer` records human attribution metadata, not cryptographic identity.
- **Non-overwrite & path containment:** Existing artifacts and export files are protected unless `--overwrite` is passed explicitly; path traversal (`..`) is rejected; failed exports leave existing files intact.
- **No execution or verdict mutation:** Requirements, bindings, runs, M2 execution, M4 verdicts, and M18/M19 coverage/traceability remain untouched.
- **Optional YAML:** YAML parsing requires installing `PyYAML`; JSON is supported out of the box with zero extra dependencies.

---

## 11. Approved Contract Draft Integration Investigation (M20.8A — Read-Only)

**Status:** Architecture Investigation Only (No Implementation Changes)

### 11.1 Verified Existing Integration Points

| Layer | Module / Models Inspected | Key Persistence / Authority |
|---|---|---|
| **Project Storage** | `project/models.py` (`ArtifactCategory`), `project/storage.py` (`resolve_contained_path`, `validate_safe_relative_name`, `_no_duplicate_keys_hook`) | Isolated categories: `requirements`, `models`, `approvals`, `bindings`, `runs`, `reports`, `artifacts` |
| **M3 Requirements** | `requirements/models.py` (`ProvenancedClaim`, `ProvenanceKind`, `EvaluabilityKind`, `RequirementStatus`, `SourceSpan`) | `requirements/` — authoritative human-authored specs and clarifications |
| **M6 / M2 Bindings & Execution** | `stateflow/models.py` (`_ALLOWED_HTTP_METHODS`, `freeze_json_value`, `SecretReference`) | `bindings/` — user-configured `ActionBinding`s and `InitialStateSetup` (no plaintext secrets); M2 is sole HTTP runner |
| **M4 Oracle** | `oracle/models.py` (`AssertionKind` — 12 deterministic kinds, `OracleVerdictKind`, `ImplementationStatus`, `EvaluationContext`) | `runs/` — sole verification verdict authority from observed runtime traces |
| **M18 Coverage** | `coverage/models.py` (`AssertionStrength`, `EvidenceSufficiency`, `EvidenceLayer`: `RUNTIME_OBSERVED` / `STATIC_ADVISORY` / `HISTORICAL_HINT`) | Derived read-only coverage & evidence-sufficiency assessments |
| **M19 Traceability** | `coverage/assertion_meta.py` (`AssertionMetadataSidecar`, `content_sha256`, `_FORBIDDEN_KEYS`) | Immutable redacted sidecars alongside `RunRecord` in `runs/` |
| **M20 Contracts** | `contracts/synthesizer.py` (`DraftRequestPayload`, `DraftAssertionCandidate`, `DraftSynthesisResult`), `contracts/review.py` (`ContractDraftReviewRecord`), `services/contract_service.py`, `cli/commands/contract.py` | Normalized contracts & drafts in `artifacts/`; human review records in `approvals/` |

### 11.2 Integration Options Comparison

| Option | Summary | Reused Models | Key Risks / Trade-Offs |
|---|---|---|---|
| **A. Intermediate spec format** | Export approved assertions into a standalone contract-verification spec JSON | `DraftSynthesisResult`, `ContractDraftReviewRecord`, `AssertionKind` | Clean separation, zero pollution of M3/M2; adds a new file format to load |
| **B. Convert to M3 requirement drafts** | Translate approved assertions into `ProvenancedClaim` / `AtomicRequirement` drafts | `ProvenanceKind`, `EvaluabilityKind`, `SourceSpan` | Blurs intended API contract with authoritative user requirements; `SourceSpan` expects offsets into requirement text, not OpenAPI schemas |
| **C. Convert to M2 `ActionBinding` drafts** | Map approved payload drafts & `binding_templates` into `bindings/` JSON drafts | `ActionBinding`, `SecretReference`, `freeze_json_value` | Directly useful for execution; risks overwriting user bindings or embedding stale schema defaults if not human-gated |
| **D. Explicit human-confirmed import workflow** | CLI command (`contract import-approved ... --confirm`) that validates review & contract SHA-256 and creates **new**, non-overwriting draft artifacts with embedded provenance | `ContractService`, `project.storage`, `ArtifactCategory.BINDINGS` / `ARTIFACTS` | Strongest safety, preserves existing projects, keeps human approval explicit and auditable |

### 11.3 Recommended Architecture (Minimal Safe Combination: **A + C via D**)

1. **Assertions stay separate from M3 requirements.** Do **not** auto-convert OpenAPI assertions into authoritative M3 `AtomicRequirement`s. Keep them as a separate contract-derived verification bundle (Option A) labeled advisory/contract-sourced; humans remain the source of truth for requirements.
2. **Payload drafts become `ActionBinding` *draft* templates only via explicit import (Option C via D).** Reuse existing `SecretReference` placeholders for auth schemes and never embed plaintext secrets.
3. **Human approval remains explicit in two places:** (a) per-draft review in `ContractDraftReviewRecord` (`--reviewer ... --confirm`) and (b) explicit `--confirm` on import into project `bindings/` or `artifacts/`.
4. **Provenance & fingerprints retained inside imported artifacts:** Embed `contract_id`, `contract_sha256`, `draft_set_name`, `draft_set_sha256`, `review_id`, `review_sha256`, and original `operation_id` / schema path on every imported entry.
5. **M4 consumes evidence strictly from runtime observations.** OpenAPI declarations never satisfy an assertion by themselves; M4 evaluates approved assertions only against actual M2 `ExecutionTrace` observations.
6. **M18/M19 preserve origin layer.** Contract-derived assertions are tagged with contract provenance and enter M18 as `RUNTIME_OBSERVED` **only** after M2 executes them and M4 evaluates them (never before execution). M19 sidecars already enforce `_FORBIDDEN_KEYS` redaction and canonical `content_sha256`.
7. **Contract drift after import fails closed (or warns visibly).** When an OpenAPI contract changes, its `content_sha256` diverges from the imported artifact's recorded `contract_sha256`, flagging the artifact as stale and requiring re-review before new imports or trusting drift-sensitive assertions.

### 11.4 Dependency-Aware M20.8 Roadmap

| Milestone | Scope | Files Likely to Change | Acceptance Criteria |
|---|---|---|---|
| **M20.8B (Minimum Safe)** | Explicit, non-overwriting import command (`featureguard contract import-approved ... --confirm`) validating review + contract + draft-set SHA-256 and writing a versioned contract-binding/assertion bundle into `bindings/` or `artifacts/` with full provenance | `services/contract_service.py`, `cli/commands/contract.py`, `cli/parser.py`, `tests/unit/test_contract_import.py` | Missing `--confirm`, stale SHA-256, tampered review, or existing target all fail closed; zero auto-import; zero overwrite |
| **M20.8C (Additional)** | Staleness check helper comparing imported bundle `contract_sha256` against current persisted contract; surfaced in `contract show` / `contract list` and advisory warnings | `services/contract_service.py`, `cli/commands/contract.py`, unit tests | Changed contract reports stale imported artifacts deterministically without mutating M4 verdicts |
| **Deferred (Post-M20)** | Optional M6 `ActionBinding` loader bridge, dashboard UI for contract review/import, optional `featureguard[yaml]` extra, SSRF-pinned remote OpenAPI fetch | Out of scope for M20.8 | Deferred until requested |

**Security & Test Requirements for M20.8B:** Test non-overwrite, path containment, missing `--confirm`, stale contract/draft-set SHA-256, tampered review record, secret-ref placeholder preservation (no plaintext secrets), and untouched M3/M4/M18/M19 artifacts. Zero new dependencies.

---

## 12. Approved Contract Draft Import Bundle (M20.8B)

M20.8B implements the minimum safe Option A + C via D workflow without modifying `requirements/`, `bindings/`, `models/`, or `runs/`:

- **Model (`src/featureguard/contracts/import_bundle.py`):** Immutable `ApprovedContractImportBundle` (`schema_version = "1.0"`) with canonical `content_sha256`, `import_id`, timezone-aware `imported_at`, `importer_id` / `reviewer_id` attribution, `contract_id` / `contract_sha256`, `draft_set_name` / `draft_set_sha256`, `review_id` / `review_sha256`, `source_operation_ids`, `approved_draft_ids`, approved-only payload/assertion drafts, matching `binding_templates`, and hard invariants `advisory_only=True`, `auto_imported=False`, `executable=False`.
- **Service (`ContractService.import_approved_drafts` / `load_import_bundle`):** Loads persisted contract, draft set, and review record; validates integrity and SHA-256 bindings fail-closed; rejects plaintext secret keys (allowing structured `SecretReference` placeholders such as `${API_KEY}`, `env:...`, `secret_ref:...`, or `{"env_var": ...}`); persists atomically under `ArtifactCategory.ARTIFACTS` with non-overwrite default.
- **CLI:**

```powershell
featureguard --project-path .\workspace contract import-approved students_drafts `
  --review students_review `
  --reviewer bob `
  --save-as students_import `
  --confirm
```

- **Requirements & Boundaries:** `--confirm` and non-empty `--reviewer` are mandatory. Fingerprints are derived from persisted workspace artifacts, never trusted from CLI input. Imported bundles remain non-executable intermediate artifacts; M2 remains the sole HTTP runner, M4 remains the sole verdict authority, and M18/M19 remain untouched.
- **Relationship to Future M20.8C:** M20.8C can read persisted import bundles' `contract_sha256` and compare them deterministically against current contracts to surface staleness warnings without mutating M4 verdicts.

---

## 13. Deterministic Contract Staleness Detection (M20.8C)

M20.8C adds read-only SHA-256 staleness detection comparing persisted `ApprovedContractImportBundle` artifacts against their persisted OpenAPI contracts.

- **States (`ContractImportStalenessStatus`):**
  - `current` — persisted contract SHA-256 matches `bundle.contract_sha256`.
  - `stale` — persisted contract exists, but its SHA-256 differs (bundle preserved as historical evidence).
  - `contract_not_found` — referenced contract is absent from the workspace (never reported as `current`).
  - `invalid_bundle` — bundle is malformed or fails `content_sha256` integrity validation.
  - `unverifiable` — comparison cannot safely complete (e.g., corrupted contract or multiple contracts sharing the same `contract_id` without `--contract`).
- **Fingerprint Authority:** Strictly canonical SHA-256 comparison — never timestamps, filenames, or draft IDs.
- **CLI Usage & Exit Behavior:**

```powershell
featureguard --project-path .\workspace contract imports check students_import
featureguard --project-path .\workspace contract imports check students_import --contract students_v1 --json
```

  - Returns exit code `0` for completed read-only checks (including `stale`, which emits a warning status line in text mode and `"status": "stale"` in `--json`).
  - Returns non-zero (`NOT_FOUND` / `INVALID_USAGE`) when `<import_name>` itself does not exist or CLI arguments are invalid.
- **Safety & Re-Import Workflow:** Strictly read-only (never modifies, deletes, overwrites, or repairs bundles/contracts/reviews, and never touches `requirements/`, `bindings/`, `models/`, `runs/`, M2, M4, M18, or M19). When a bundle is `stale`, a human must regenerate drafts from the updated contract, record a new review, and run `featureguard contract import-approved` under a new bundle name.
