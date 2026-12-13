# FeatureGuard M7.0 — AI Integration Architecture & Threat Model

**Project Status:** M1 (Foundation/API), M2 (Deterministic HTTP Runner), M3 (Requirement Intelligence), M4 (Independent Verification Oracle), M5 (Static Code Intelligence), M6 (StateFlow Intelligence), and M6.7 (Unified Orchestration) are **complete** and checkpointed at Git commit `bab70e195612219870dfab926face78da7d45bc4` (`master`).

**Architectural Invariant:** *The LLM proposes. Deterministic validation checks. The Runner executes. The Oracle judges.*

---

## 1. Existing Architecture Assessment

Inspection of the committed codebase confirms:
- **M1 (`safety.py`, `config.py`, `api/app.py`):** `validate_target_url` and `classify_ip_address` enforce SSRF/IP safety and loopback rules.
- **M2 (`runner/executor.py`, `runner/config.py`, `runner/variables.py`):** `run_sequence` executes `TestSequence`s over `PinnedHTTPTransport` with bounded response sizes (`max_response_bytes`), timeouts, and secret redaction.
- **M3 (`llm/`, `requirements/`):**
  - `LLMProvider` (`generate(request: LLMRequest) -> LLMResponse`), `LLMRequest`, `LLMResponse`, and provider-neutral exceptions (`LLMError`, `LLMConnectionError`, `LLMTimeoutError`, `LLMResponseError`) exist in `llm/base.py`.
  - `LLMConfig` (`llm/config.py`) enforces `provider="ollama"`, literal loopback IP (`127.0.0.1` or `::1`), explicit `model`, finite `timeout_s`, and `allow_cloud_fallback=False`.
  - `OllamaProvider` (`llm/ollama.py`) posts non-streaming JSON to `/api/chat` with `follow_redirects=False` and `trust_env=False`.
  - `analyze_requirements` (`requirements/analyzer.py`) performs sectionization, prompt generation (`requirements/prompts.py`), single repair retry, verbatim `SourceSpan` grounding, and `validate_spec`.
- **M4 (`oracle/evaluator.py`, `oracle/validator.py`):** `evaluate_spec` and `validate_oracle_mapping` serve as the sole `PASS` / `FAIL` / `INSUFFICIENT_EVIDENCE` / `NOT_EVALUABLE` / `BLOCKED_BY_SPEC` authority.
- **M5 (`code_intel/pipeline.py`):** `analyze_codebase_with_traceability` provides strictly advisory static code evidence.
- **M6 (`stateflow/`):** `build_state_model` produces a skeleton `StateModel` (`variables=()`). Typed `StateModel` validation, dependency graphs, scenario generation, and `STRICT_BUNDLE` compilation (`compile_scenarios`) are complete.
- **M6.7 (`orchestrator.py`):** `run_verification_workflow` coordinates M1–M6 with separated approval gates and halts skeleton models at `WorkflowStatus.AWAITING_MODEL_ENRICHMENT`.

---

## 2. Proposed AI Provider Architecture

```mermaid
flowchart LR
    M3["M3 Requirement Analyzer"] -->|"generate(LLMRequest)"| P["LLMProvider Protocol (Unchanged)"]
    M7E["M7 StateModel Enrichment"] -->|"generate(LLMRequest)"| P
    M7E -.->|"optional health probe"| H["SupportsHealthCheck Protocol"]
    P --> O["OllamaProvider (Local Loopback)"]
    H -.-> O
    P -.->|"future explicit opt-in"| C["Cloud Provider Adapter"]
```

- **Backward-Compatible `LLMProvider`:** Keep `LLMProvider.generate(self, request: LLMRequest) -> LLMResponse` unchanged so all existing fake/mock providers continue working without modification.
- **Optional `SupportsHealthCheck` Protocol:** Define a separate `@runtime_checkable` `SupportsHealthCheck(Protocol)` with `check_health(self) -> ProviderHealthResult`.
- **Three-Way State Distinction:**
  1. **Server availability:** Whether the provider endpoint (e.g. Ollama daemon at `127.0.0.1:11434`) is reachable.
  2. **Model availability:** Whether the configured `model` is installed/loaded on the server.
  3. **Successful inference:** Whether `/api/chat` completed within `timeout_s` and `max_response_bytes` without truncation (`done_reason != "length"`) and returned non-empty structured output.

---

## 3. Ollama Integration Design

Hardening `OllamaProvider` and `LLMConfig` for M7.1:
- **Response-size bounding:** Stream `/api/chat` responses in chunks up to `LLMConfig.max_response_bytes` (default `512 * 1024`), raising `LLMResponseError` if exceeded (mirroring M2's streamed limit).
- **Truncation detection:** Inspect Ollama's `done` and `done_reason` fields; if `done is False` or `done_reason == "length"`, raise `LLMResponseError` rather than parsing truncated JSON.
- **Health & model probe:** Implement `SupportsHealthCheck.check_health()` using `GET /api/tags` (server + installed models) and/or `POST /api/show` (explicit model check), returning `ProviderHealthResult(server_reachable, model_available, detail)` without making an inference call.
- **Bounded retries:** Add `LLMConfig.max_retries: int = 1` for transient `LLMConnectionError` / `LLMTimeoutError` only; never retry `4xx` responses or schema-validation errors.
- **Response metadata:** Extend `LLMResponse` with backward-compatible optional defaults (`finish_reason: str | None = None`, `truncated: bool = False`).

---

## 4. AI-Assisted Requirement Interpretation

Hardening `requirements/prompts.py` and `requirements/analyzer.py` for M7.2:
- **Prompt versioning:** Export `PROMPT_VERSION` in `prompts.py` for auditability.
- **Input-size bounds:** Enforce `max_input_chars` and `max_sections` before calling `LLMProvider` to prevent context exhaustion.
- **Untrusted-data framing:** Wrap `section.text` in explicit structural delimiters stating that embedded instructions inside requirement prose must be ignored.
- **Deterministic grounding preserved:** `analyze_requirements` continues to forbid `ProvenanceKind.CLARIFIED` from LLM output, requires verbatim `SourceSpan`s for `EXPLICIT` claims, and validates the final spec with `validate_spec`.

---

## 5. AI-Assisted StateFlow Enrichment

Closing the M6 skeleton-model gap (`stateflow/enrichment.py` in M7.3):
- **Input:** Validated `ExpectedBehaviourSpec`, optional advisory `CodeEvidence` labels (route paths/entity names only, never raw candidate docstrings/comments as expected behaviour), and an `LLMProvider`.
- **Output:** A candidate `StateModel` + `EnrichmentReport` containing typed `StateEntity`, `StateVariable`, `StateCondition`, `StateMutation`, `EntityLifecycleEffect`, `ExpectedStatusSpec`, `ObservationExpectation`, and `StateInvariant` proposals.
- **Mandatory provenance constraint:** AI-proposed elements that are not directly backed by an `EXPLICIT` or `CLARIFIED` claim in `ExpectedBehaviourSpec` must be tagged `ProvenanceKind.INFERRED`, ensuring M6 `dependencies.py` and `generator.py` never treat them as `PROVEN_ENABLING` or authoritative.
- **No autonomous promotion:** Enrichment produces a *candidate* `StateModel` for human review; it never executes against the target app automatically.

---

## 6. Structured Output Validation

Two-stage validation for all LLM JSON outputs:
1. **Stage 1 — Syntactic & Schema Validation:** Reject truncated responses (`response.truncated`), parse JSON, and validate against strict Pydantic `BaseModel`s (`extra="forbid"`) checking required fields, enum values, and types.
2. **Stage 2 — Semantic & Grounding Validation:**
   - For M3: `validate_spec` checks verbatim `SourceSpan`s and `ProvenanceKind` rules.
   - For M6: `validate_state_model` checks duplicate IDs, dangling entity/variable/claim references, type-operator compatibility, and provenance consistency.
- A syntactically valid JSON payload **never** becomes an authoritative domain object unless Stage 2 passes.

---

## 7. Provenance and Approval Architecture

- **Initial Approval Boundary (Decided):**
  - The orchestrator's approval boundary for typed `StateModel`s is an **explicitly approved, caller-supplied, typed, and deterministically validated `StateModel`** passed into `OrchestrationRequest.state_model`.
  - **Do not introduce suggestion-ID approval yet.**
  - AI enrichment outputs a candidate `StateModel` that a human/caller inspects, edits if needed, and explicitly supplies as `request.state_model` on a subsequent run.
- **Existing Approval Gates Preserved:**
  - `ActionBinding.approval_status == BindingApprovalStatus.APPROVED` (M6 compiler).
  - `setup_authorized: bool = False` default (M6 compiler).
  - `require_clarifications_resolved` gate (M6.7 orchestrator).

---

## 8. M6.7 Integration

- `run_verification_workflow` (`orchestrator.py`) continues to use `ExpectedBehaviourSpec` from M3 and `StateModel` from `request.state_model` (or `build_state_model(spec)`).
- When `not model.variables`, `orchestrator.py` halts at `WorkflowStatus.AWAITING_MODEL_ENRICHMENT`. An optional `enrichment_provider` (in M7.4/M7.5) can attach a validated candidate `StateModel` to the result for caller review without executing M2 or M4.
- M4 `evaluate_spec` remains the **final and sole verification authority** (`PASS` / `FAIL` / `INSUFFICIENT_EVIDENCE` / `NOT_EVALUABLE` / `BLOCKED_BY_SPEC`).
- An optional read-only result explainer may summarize `VerificationReport` for humans without altering any verdict or `ImplementationStatus`.

---

## 9. Security Threat Model and Mitigations

| Threat | Scenario | Impact | Preventive Controls | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Prompt injection in requirements** | Text instructs LLM to mark unstated rules `explicit` or `PASS` | False `EXPLICIT` claims | Delimited untrusted-data framing; M4 ignores LLM text | `SourceSpan` grounding failure (`validate_spec`) | Fail closed (`RequirementExtractionError`) |
| **Injection in candidate code** | Malicious docstring in M5 `CodeEvidence` | LLM invents expected behaviour | Exclude raw candidate docstrings/comments from expectation prompts | Claim-to-spec provenance check | Reject ungrounded suggestions |
| **Hallucinated state/statuses** | LLM invents HTTP 201 or `Inventory` restore | False FAILs | `INFERRED` provenance + caller-supplied `StateModel` boundary | `validate_state_model` & M6 authority checks | Halt at `AWAITING_MODEL_ENRICHMENT` |
| **Oversized / truncated JSON** | Runaway Ollama generation or cut-off JSON | Memory spike / parse error | Streamed `max_response_bytes` + `done_reason` check + Pydantic `extra="forbid"` | `LLMResponseError` | Fail closed |
| **Secret leakage to cloud** | Auth headers/passwords in prompts or cloud fallback | Credential exposure | Never pass `ActionBinding` secrets to LLM; `allow_cloud_fallback=False` | Secret-safety tests on prompts & `repr(result)` | Block external transmission |
| **SSRF / unsafe provider URL** | `base_url` points to metadata IP or `localhost` DNS | Internal network SSRF | Literal loopback IP check (`127.0.0.1` / `::1`), `follow_redirects=False` | `LLMConfig.__post_init__` `ValueError` | Reject config before network I/O |
| **Ollama down / missing model** | Daemon stopped or model not pulled | Inference failure | `SupportsHealthCheck.check_health()`, bounded retries | `LLMConnectionError` / `LLMResponseError` | Halt safely; **no** cloud fallback |

---

## 10. Local and Cloud Provider Isolation

- **Local-only default:** `provider="ollama"`, `base_url="http://127.0.0.1:11434"`, `allow_cloud_fallback=False`.
- **No automatic cloud fallback:** `LLMConfig` rejects `allow_cloud_fallback=True`. A local Ollama failure never transmits user requirements or code to any external service.
- **Future cloud opt-in:** Requires explicit `provider` selection, explicit `model`, explicit `allow_cloud_provider=True`, and an explicit environment credential handle (never logged or hashed into `workflow_id`).

---

## 11. Testing Strategy

- **Provider unit tests:** Mock HTTPX transports testing `SupportsHealthCheck` (server down vs model missing vs ready), streamed `max_response_bytes` enforcement, `done_reason="length"` rejection, bounded retries, and `allow_cloud_fallback=False`.
- **Requirement & enrichment unit tests:** Fake `LLMProvider`s testing malformed JSON, extra Pydantic fields, prompt-injection payloads, `INFERRED` provenance enforcement, and `validate_state_model` rejection of contradictory suggestions.
- **Orchestration & E2E tests:** Verify unapproved/skeleton models halt at `AWAITING_MODEL_ENRICHMENT`, caller-supplied validated `StateModel`s execute through M2 + M4, and Ollama failures never fall back to cloud.

---

## 12. M7.1–M7.5 Implementation Roadmap

| Milestone | Scope | Key Modules | Acceptance Criteria |
| :--- | :--- | :--- | :--- |
| **M7.1** | Hardened Provider & Ollama Connectivity | `llm/base.py`, `llm/config.py`, `llm/ollama.py`, `tests/unit/test_llm_ollama.py` | `SupportsHealthCheck`, `max_response_bytes` streaming, `done_reason` truncation check, bounded retries |
| **M7.2** | Hardened AI Requirement Interpretation | `requirements/prompts.py`, `requirements/analyzer.py`, `tests/unit/test_requirements_analyzer.py` | `PROMPT_VERSION`, input-size bounds, injection delimiters, strict Pydantic candidate validation |
| **M7.3** | AI-Assisted StateFlow Enrichment | `stateflow/enrichment.py`, `tests/unit/test_stateflow_enrichment.py` | Candidate `StateModel` generation from `ExpectedBehaviourSpec`, `INFERRED` provenance, `validate_state_model` |
| **M7.4** | M6.7 Enrichment & Health Integration | `orchestrator.py`, `tests/unit/test_orchestrator.py` | Optional candidate `StateModel` attachment at `AWAITING_MODEL_ENRICHMENT`, caller-supplied approval boundary preserved |
| **M7.5** | AI-Assisted E2E & Optional Explainer | `orchestrator.py`, `tests/integration/test_orchestrator_ai_e2e.py` | E2E verification with local/mock Ollama + loopback HTTP server; M4 remains sole verdict authority |

---

## 13. M7.3 Architecture & Design: AI-Assisted StateFlow Enrichment

### 13.1 Existing Architecture Assessment
Direct inspection of `requirements/`, `llm/`, `stateflow/`, and `orchestrator.py` establishes:
- **M3 (`requirements/analyzer.py`, `validator.py`):** Produces grounded `ExpectedBehaviourSpec`s with `RequirementAnalysisMetadata`, `PROMPT_VERSION`, `SCHEMA_VERSION`, and `RequirementInputLimitError`.
- **M6.4 (`stateflow/model_builder.py`):** `build_state_model(spec)` emits a structural skeleton `StateModel` with `variables=()`, `entities=()`, and transitions lacking typed `preconditions`/`mutations`/`expected_observations`.
- **M6.3 (`stateflow/validator.py`):** `validate_state_model(model, spec=spec, limits=limits)` validates duplicate IDs, dangling entity/variable/transition references, type-operator compatibility, contradictory conditions/mutations, and `ClaimSourceRef` provenance equality against `spec` (`PROVENANCE_MISMATCH`, `DANGLING_CLAIM_REF`, clarification checks).
- **Critical Contract Finding (`stateflow/validator.py`):** `_validate_claim_ref_against_spec` requires `ClaimSourceRef.provenance` to equal the referenced M3 claim's actual provenance in `spec`. Consequently, if an AI translates an `EXPLICIT` M3 prose claim into a typed `StateMutation`, `ClaimSourceRef.provenance` must still match `EXPLICIT` to pass `validate_state_model`, meaning **AI-translation uncertainty cannot be represented solely by mutating `ClaimSourceRef.provenance` to `INFERRED` without triggering `PROVENANCE_MISMATCH`** — it must be tracked at the candidate-proposal & human-review layer.
- **M6.5–M6.7 (`dependencies.py`, `generator.py`, `compiler.py`, `orchestrator.py`):** Expect a validated typed `StateModel` (`OrchestrationRequest.state_model`), enforce `STRICT_BUNDLE`, and halt skeleton models at `WorkflowStatus.AWAITING_MODEL_ENRICHMENT`.

### 13.2 Proposed Module Boundaries
- **Location:** `src/featureguard/stateflow/enrichment.py` (with prompt templates in `src/featureguard/stateflow/enrichment_prompts.py` and limits in `src/featureguard/stateflow/config.py`).
- **Why inside `stateflow/`:** Enrichment directly constructs and validates `StateModel` domain objects (`StateEntity`, `StateVariable`, `StateCondition`, `StateMutation`, `StateTransition`, `StateInvariant`) using `validate_state_model` and `StateFlowLimits`.
- **Strict isolation:** `enrichment.py` consumes only `ExpectedBehaviourSpec` + `LLMProvider` (never `CodeEvidence` for expected behaviour, never `runner/`, never `oracle/`).

### 13.3 Data Flow

```mermaid
flowchart TD
    SPEC["M3 ExpectedBehaviourSpec (Authoritative)"] --> ENR["M7.3 StateModel Enrichment (enrichment.py)"]
    LLM["Hardened LLMProvider (M7.1)"] <-->|"JSON-only, bounded"| ENR
    ENR --> PARSE["Strict Schema & Reference Parser"]
    PARSE --> VAL["M6 validate_state_model(candidate, spec=spec)"]
    VAL --> CAND["EnrichmentCandidateResult (PROPOSED / VALIDATED)"]
    CAND -->|"Human Review & Explicit Approval"| REV["Reviewed StateModel + ModelApprovalRecord"]
    REV -->|"Caller passes approved StateModel"| ORCH["M6.7 OrchestrationRequest.state_model"]
    ORCH --> DEP["M6 Dependencies & Generator"]
    DEP --> CMP["M6 STRICT_BUNDLE Compiler"]
    CMP --> RUN["M2 HTTP Runner"]
    RUN --> ORC["M4 Independent Oracle (Final Verdict)"]
```

### 13.4 Candidate Model Lifecycle

```mermaid
stateDiagram-v2
    [*] --> GENERATED : LLM JSON parsed
    GENERATED --> VALIDATED : validate_state_model passes
    GENERATED --> INVALIDATED : schema or validation fails
    VALIDATED --> AWAITING_REVIEW : packaged for human review
    AWAITING_REVIEW --> APPROVED : reviewer confirms support & fingerprint
    AWAITING_REVIEW --> REJECTED : reviewer rejects
    AWAITING_REVIEW --> MODIFIED : reviewer edits model (new candidate_id)
    MODIFIED --> VALIDATED : re-validate modified model
    MODIFIED --> INVALIDATED : re-validation fails
    APPROVED --> INVALIDATED : spec, model, schema, or validator changes
```

- **Modification identity rule:** Editing a candidate creates a **new `candidate_id`**, sets `parent_candidate_id` to the prior candidate, increments `candidate_version`, computes a new canonical fingerprint, returns to `VALIDATED` (via `validate_state_model`) → `AWAITING_REVIEW`, and requires fresh semantic review. A modified candidate **never** inherits its parent's approval.
- **Rejected / Invalidated rule:** `REJECTED` and `INVALIDATED` candidates must never be silently reused.
- **Single-fingerprint scope:** An approval applies strictly to one exact `approval_fingerprint`, never to a family of future candidates.

### 13.5 Proposed Data Contracts (with Classification)

| Contract | Classification | Purpose |
| :--- | :--- | :--- |
| `ExpectedBehaviourSpec`, `ClaimSourceRef`, `StateModel`, `StateEntity`, `StateVariable`, `StateTransition`, `StateCondition`, `StateMutation`, `StateInvariant`, `ObservationExpectation`, `ExpectedStatusSpec` | **Already implemented** | Unchanged M3 & M6 domain contracts (backward compatibility preserved). |
| `StateFlowLimits` (`max_enrichment_prompt_chars`, `max_enrichment_retries`) | **Extension to existing contract** | Adds bounded prompt/retry limits for enrichment with safe defaults. |
| `SemanticSupportStatus(StrEnum)` (`HUMAN_CONFIRMED_SUPPORTED`, `AI_PROPOSED_UNREVIEWED`, `UNSUPPORTED`, `UNRESOLVED`) | **New contract** | Separates semantic entailment/support from M3 `ProvenanceKind`. |
| `ProposalOrigin(StrEnum)` (`AI_PROPOSED`, `DETERMINISTIC_BUILDER`, `USER_AUTHORED`) | **New contract** | Distinguishes AI-generated structures from deterministic or user-authored ones. |
| `CandidateLifecycleState(StrEnum)` (`GENERATED`, `VALIDATED`, `AWAITING_REVIEW`, `MODIFIED`, `APPROVED`, `REJECTED`, `INVALIDATED`) | **New contract** | Explicit candidate review and invalidation state machine. |
| `ElementSupportAssessment` (frozen dataclass: `element_kind`, `element_id`, `source_claims`, `proposal_origin`, `semantic_support`, `support_explanation`, `unresolved_diagnostic`) | **New contract** | Per-element provenance vs semantic-support record without breaking `StateModel`. |
| `EnrichmentGap` (frozen dataclass: `requirement_id`, `claim_ref`, `code`, `reason`) | **New contract** | Records unsupported/ambiguous claims omitted rather than guessed. |
| `EnrichmentAuditMetadata` (frozen dataclass: `prompt_version`, `schema_version`, `canonicalization_version`, `state_model_schema_version`, `stateflow_validator_version`, `spec_id`, `original_text_sha256`, `normalized_text_sha256`, `provider`, `model`, `canonical_model_sha256`, `support_assessments_sha256`, `repair_attempts_used`, `generated_at`) | **New contract** | Secret-safe audit trail of enrichment generation. |
| `ModelApprovalRecord` (frozen dataclass: `candidate_id`, `parent_candidate_id`, `candidate_version`, `canonicalization_version`, `approval_fingerprint`, `canonical_model_sha256`, `support_assessments_sha256`, `original_text_sha256`, `normalized_text_sha256`, `state_model_schema_version`, `stateflow_validator_version`, `review_status`, `reviewer_id`, `reviewed_at`, `notes`) | **New contract** | Auditable human-approval record bound to exact `approval_fingerprint`; `reviewer_id` and `reviewed_at` are caller-supplied metadata (not independent auth). |
| `StateModelEnrichmentResult` (frozen dataclass: `candidate_id`, `candidate_version`, `lifecycle_state`, `model`, `validation`, `element_assessments`, `gaps`, `metadata`) | **New contract** | Immutable output of `enrich_state_model(spec, provider, ...)`. |

### 13.6 Provenance, Semantic Support, and Authority Rules
Distinguishes four independent dimensions so an AI proposal **never** inherits `EXPLICIT` or `CLARIFIED` semantic authority merely by citing an `EXPLICIT` or `CLARIFIED` `ClaimSourceRef`:
1. **Source Provenance (`ClaimSourceRef.provenance`):** Where the cited text originated in M3 (`EXPLICIT`, `CLARIFIED`, `INFERRED`, `UNSPECIFIED`, `CONFLICTING`), verified by `validate_state_model`.
2. **Semantic Support (`ElementSupportAssessment.semantic_support`):** Whether the cited M3 claim actually entails the proposed `StateCondition`, `StateMutation`, `StateTransition`, or `StateInvariant`. The AI parser **always** sets `proposal_origin=AI_PROPOSED` and `semantic_support=AI_PROPOSED_UNREVIEWED` regardless of any value returned in LLM JSON (AI cannot self-assign `HUMAN_CONFIRMED_SUPPORTED`).
3. **Proposal Origin (`ProposalOrigin`):** Tracks `AI_PROPOSED` vs `DETERMINISTIC_BUILDER` vs `USER_AUTHORED`.
4. **Review Status (`CandidateLifecycleState`):** Tracks `AWAITING_REVIEW` → `APPROVED` / `MODIFIED` / `REJECTED` / `INVALIDATED`.
- AI must **never** fabricate `SourceSpan`s, `clarification_id`s, or `requirement_id`s.
- Claims that are `UNSPECIFIED`, `CONFLICTING`, or lack sufficient detail for typed modeling are omitted from typed transitions and recorded in `EnrichmentGap` / `StateModel.unresolved_gaps`.
- Human approval authorizes **using the reviewed `StateModel` for scenario generation**; it **never** alters M3 `ProvenanceKind` or semantic support of rejected/unconfirmed claims.
- AI-proposed dependencies (if any) are **not** trusted as `PROVEN_ENABLING`; M6 `build_dependency_graph` independently computes `DependencyStrength` via `AbstractState` simulation.

### 13.7 Human Approval, Canonical Serialization, and Fingerprint Binding

#### Canonical Serialization Contract (`CANONICALIZATION_VERSION = "sf-canon-v1.0"`)
All hashes use UTF-8 encoding of canonical JSON (`json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`):
- **Strings:** Normalized with `unicodedata.normalize("NFC", s)`.
- **Numbers:** Strict `int` (`bool` rejected/handled separately); finite `float` normalized (`-0.0` → `0.0`; `NaN`/`Inf` rejected).
- **Optional / null:** Always serialized explicitly as JSON `null` (never omitted inconsistently).
- **Enums & Dataclasses:** `StrEnum` serialized as `.value`; dataclasses converted to explicit key-value dictionaries (never `repr()` or `str()`).
- **Containers:** `MappingProxyType` → sorted-key `dict`; `tuple` → JSON array. Unordered ID-keyed collections (`entities` by `entity_id`, `variables` by `var_id`, `transitions` by `transition_id`, `invariants` by `invariant_id`, `dependencies` by `dependency_id`, `element_assessments` by `(element_kind, element_id)`, `unresolved_gaps` sorted) are sorted deterministically; ordered sequences (`preconditions`, `mutations`, `postconditions`, `expected_statuses`, `expected_observations`, `allowed_values`) preserve declared order.
- **Excluded metadata:** Volatile timestamps (`generated_at`, `reviewed_at`), `reviewer_id`, and `notes` are excluded from all hashes.

**Testable canonicalization example:**
`ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT)` serializes canonically as:
`{"clarification_id":null,"claim_ref":"action","provenance":"explicit","requirement_id":"REQ-001"}`

#### Semantic Assessment Digest (`support_assessments_sha256`)
SHA-256 over the canonical JSON array of `ElementSupportAssessment`s sorted by `(element_kind, element_id)`, where each entry includes `element_kind`, `element_id`, canonically sorted `source_claims`, `proposal_origin`, `semantic_support`, NFC-normalized `support_explanation`, and `unresolved_diagnostic`. Reordering assessments preserves the digest; changing any field (including `semantic_support` or `support_explanation`) changes the digest and invalidates approval.

#### Approval Fingerprint (`approval_fingerprint`)
SHA-256 over canonical JSON of:
`(canonicalization_version, canonical_model_sha256, support_assessments_sha256, spec_id, original_text_sha256, normalized_text_sha256, candidate_id, candidate_version, state_model_schema_version, stateflow_validator_version, limits_fingerprint)`.
- Any change to the model, semantic assessments, spec hashes, candidate ID/version, schema version, or validator version invalidates `ModelApprovalRecord` (`INVALIDATED`).

### 13.7A M7.3 / M7.4 Approval Responsibility Boundary
- **M7.3 (Enrichment & Approval Record):** Generates candidate models, validates candidates, records `ElementSupportAssessment`s, records `ModelApprovalRecord`s, verifies `approval_fingerprint`s, and **does not** execute candidate models.
- **M7.4 (M6.7 Orchestration Integration):** Integrates `ModelApprovalRecord` into `orchestrator.py`, rejects candidates without valid approval evidence or with stale `approval_fingerprint`s, revalidates `StateModel` against the current `ExpectedBehaviourSpec`, never promotes `INFERRED` provenance, and preserves all `ActionBinding` and `setup_authorized` gates.
- **Interim rule until M7.4:** Callers remain responsible for passing only human-reviewed, approved `StateModel`s into `OrchestrationRequest.state_model`.

### 13.8 Deterministic Validation vs Human Review Responsibilities
- **Deterministically validated (without human review):**
  - Strict JSON schema (`extra="forbid"`), `StateFlowLimits`, executable-code rejection.
  - `validate_state_model(model, spec=spec, limits=limits)`: dangling IDs, duplicate IDs, `StateVarType` vs `ComparisonOp`/`MutationOp` compatibility, `bool` vs `int`, contradictory conditions/mutations, `ClaimSourceRef` existence and `ProvenanceKind` equality, clarification ID consistency.
  - `approval_fingerprint` verification against `ModelApprovalRecord`.
- **AI-proposed but semantically unresolved (requires human review):**
  - Whether a cited M3 prose claim genuinely entails a proposed `StateCondition`, `StateMutation`, `EntityLifecycleEffect`, `ExpectedStatusSpec`, or `ObservationExpectation` (`AI_PROPOSED_UNREVIEWED` → `HUMAN_CONFIRMED_SUPPORTED` or `UNSUPPORTED`).

### 13.9 Prompt and Output Security
- Reuse M7.1 `OllamaProvider` (`max_response_bytes`, `done_reason`, `SupportsHealthCheck`) and M7.2 framing (`PROMPT_VERSION`, `json.dumps` payload encoding inside `<<<UNTRUSTED_REQUIREMENT_TEXT>>>` delimiters, pre-flight `max_enrichment_prompt_chars` check).
- LLM returns **structured JSON only** — no Python expressions, no `eval`/`exec`, no HTTP URLs or `ActionBinding` payloads.
- Bounded single repair retry (`max_repair_attempts <= 1`), re-checking `max_enrichment_prompt_chars` before any retry call.

### 13.10 Failure Handling
- `LLMConnectionError` / `LLMTimeoutError` / `LLMResponseError` / truncated response → fail closed (`EnrichmentError` or `INVALIDATED`), returning `model=None`.
- Invalid JSON, unexpected keys, or `validate_state_model` errors → single bounded repair retry, then fail closed (`model=None` with `StateValidationIssue`s).
- Conflicting/ambiguous requirements → preserved in `EnrichmentGap`s without inventing typed transitions.
- Human rejection (`REJECTED`) or fingerprint mismatch (`INVALIDATED`) → candidate blocked; M6.7 remains at `AWAITING_MODEL_ENRICHMENT`.

### 13.11 Threat Model and Mitigations
- **Semantic over-claim (`EXPLICIT` citation on unsupported condition):** Mitigated via `ElementSupportAssessment(semantic_support=AI_PROPOSED_UNREVIEWED)` + mandatory human review before `APPROVED`.
- **Prompt injection in `ExpectedBehaviourSpec` text:** Mitigated via JSON-encoded untrusted data framing + strict `ClaimSourceRef` validation against `spec`.
- **Stale approval replay across spec/model/schema changes:** Mitigated via multi-part `approval_fingerprint` binding and `INVALIDATED` transition.
- **Oversized / cyclic / duplicate candidate models:** Mitigated via M7.1 `max_response_bytes`, `StateFlowLimits`, and `validate_state_model`.
- **Silent promotion of `INFERRED` claims:** Mitigated via `PROVENANCE_MISMATCH` in `validate_state_model` and M4/M6 `_AUTHORITATIVE_PROVENANCES` checks.

### 13.12 Testing Strategy
- Fake `LLMProvider` unit tests (`tests/unit/test_stateflow_enrichment.py`): valid typed enrichment starts as `AWAITING_REVIEW` with `AI_PROPOSED_UNREVIEWED` semantic support (even when citing `EXPLICIT` claims), `INFERRED` preservation, unsupported prose → `EnrichmentGap`, prompt-injection/delimiter escape, unexpected JSON keys, fabricated `requirement_id`/`clarification_id`, contradictory mutations rejected by `validate_state_model`, truncated response, bounded repair retry, `MODIFIED` generating a new `candidate_id`, and `approval_fingerprint` invalidation when `model`, `spec` hashes, schema version, or validator version change.

### 13.13 Explicit Non-Goals (M7.3 Scope)
- Cloud provider integration, automatic app launching, automatic `ActionBinding` generation, replacing M4 Oracle or M6 deterministic scenario generator, automatic approval, arbitrary code execution, or autonomous agent loops.

### 13.14 Recommended Implementation Sequence for M7.3
1. **M7.3A:** Extend `StateFlowLimits` (`config.py`) and add `enrichment_prompts.py` (`ENRICHMENT_PROMPT_VERSION`, `ENRICHMENT_SCHEMA_VERSION`, JSON-encoded untrusted framing).
2. **M7.3B:** Implement `enrichment.py` contracts (`StateModelEnrichmentResult`, `EnrichmentGap`, `EnrichmentAuditMetadata`, `ModelApprovalRecord`), strict JSON parser, `validate_state_model` integration, and bounded repair loop.
3. **M7.3C:** Add `tests/unit/test_stateflow_enrichment.py` adversarial unit suite and export enrichment API from `stateflow/__init__.py`.
