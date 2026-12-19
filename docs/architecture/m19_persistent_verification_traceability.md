# FeatureGuard M19.1 — Persistent Verification Traceability
## Architecture Investigation & Proposal

**Status:** Investigation & Architecture Proposal Only (No Implementation)  
**Baseline:** `master` @ `80d8b96e81b78360f3f64d5417ee02ad33c57558`  
**Package Version:** `0.2.0rc1`  
**Scope:** Read-only architecture analysis; zero Python source files modified.

---

## 1. Existing Architecture Findings (Source-Grounded)

Direct inspection of the repository confirms the exact verification persistence layout:

- **Workspace artifact root (`src/featureguard/project/storage.py:79-114`):** Artifacts are stored directly under `<project_root>/<category.value>/<name>.json` (for runs: `<project_root>/runs/<run_name>.json` via `ArtifactCategory.RUNS`), protected by:
  - Single-segment filename allowlist (`_ARTIFACT_NAME_RE = ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).
  - Reparse-point rejection (`_reparse_kind`: rejects symlinks and Windows junctions via `os.lstat`).
  - Duplicate JSON key rejection (`_no_duplicate_keys_hook`).
  - Bounded size (`DEFAULT_MAX_JSON_BYTES = 4 MiB`).
  - Atomic JSON persistence.
- **`RunRecord` (`src/featureguard/services/models.py:61-83`):** Immutable dataclass (`schema_version = DOMAIN_SERIALIZATION_VERSION = "1.0"`) storing `workflow_id`, `project_id`, `status`, `spec_id`, `spec_hashes`, `candidate_id`, `candidate_version`, `approval_fingerprint`, `verification_report`, `explanation_result`, `diagnostics`, etc. It has **no** fields for `OracleMapping` or `ExecutionTrace`.
- **`OrchestrationResult` (`src/featureguard/orchestrator.py:377-395, 1602-1606, 1782`):** During evaluation, `bundle.combined_oracle_mapping` (`OracleMapping`) and runtime `ExecutionTrace` objects exist in memory. Only `verification_report=report` is placed on `OrchestrationResult`.
- **`VerificationService.run_verification` (`src/featureguard/services/verification_service.py:197-228`):** Constructs `RunRecord` from `OrchestrationResult` and persists it with `save_artifact(handle.root_path, ArtifactCategory.RUNS, target_run_name, serialize_run_record(record), ...)`.
- **`CoverageService.analyze` (`src/featureguard/services/coverage_service.py:92-125`):** Loads `ExpectedBehaviourSpec` and `RunRecord` from disk, passes `oracle_mapping=None` and `traces=None` into `build_coverage_matrix(...)`, and explicitly warns that `OracleMapping` and raw `ExecutionTrace` are unavailable.

**Note on storage path:** Existing workspace runs live in `<project_root>/runs/<run_name>.json` (not `artifacts/runs/`). Any sidecar should reuse `ArtifactCategory.RUNS` containment at `<project_root>/runs/<run_name>.assertion_meta.json` (note `.` is already allowed by `_ARTIFACT_NAME_RE`).

---

## 2. Exact Metadata-Loss Lifecycle Trace

```text
1. Requirement Spec creation         → Persisted (<project_root>/requirements/<spec>.json)
2. OracleMapping creation (in M6)    → In memory as bundle.combined_oracle_mapping
3. Runtime HTTP execution (M2)       → In memory as list[ExecutionTrace]
4. M4 Oracle evaluation              → In memory; reads mapping + traces → VerificationReport
5. OrchestrationResult return        → ★ LOSS POINT #1: mapping & traces dropped; only VerificationReport returned
6. RunRecord persistence (M8)        → ★ LOSS POINT #2: RunRecord has no assertion-metadata or sidecar reference
7. Later CLI coverage analyze (M18)  → Receives oracle_mapping=None, traces=None → strengths(w=0, m=0, s=0)
```

M18's `build_coverage_matrix` and `classify_assertion_strength` are already fully functional when supplied an `OracleMapping`; the **only** blocker for CLI-driven assertion-strength reporting is the two loss points above.

---

## 3. Persistence Options Comparison

| Criterion | Option A: Sidecar Only | Option B: Extend `RunRecord` | Option C: Hybrid *(Recommended)* |
|---|---|---|---|
| **Backward compatibility (M1–M18)** | High (RunRecord untouched) | Medium (adds optional fields to v1.0 envelope) | **High** (optional default `None` reference fields; old runs load identically) |
| **Payload bloat on `runs list` / `runs show`** | Zero | High (embeds every assertion) | **Zero** (lightweight metadata stays in sidecar) |
| **Integrity binding to run** | Weak (filename match only) | Strong (same JSON file) | **Strong** (`assertion_meta_sha256` & `assertion_meta_ref` recorded on `RunRecord`, cross-checked on load) |
| **Secret / raw-body isolation** | High | Medium (same file as reports) | **High** (strict dedicated allowlist schema forbidding raw bodies & headers) |
| **Failure isolation** | High (corrupt sidecar cannot break `runs show`) | Low (corrupt metadata breaks entire `RunRecord`) | **High** (corrupt sidecar fails closed for M18 metadata only; M4 `RunRecord` stays readable) |
| **Implementation complexity** | Low | Low–Medium | **Low–Medium** |

---

## 4. Recommended Architecture: Option C (Hybrid Reference + Versioned Sidecar)

Persist minimal, redacted assertion metadata in a separate bounded artifact strictly inside `ArtifactCategory.RUNS`:

```text
<project_root>/runs/<run_name>.json                  # Existing RunRecord (+2 optional defaulted fields)
<project_root>/runs/<run_name>.assertion_meta.json   # New bounded M19 AssertionMetadataSidecar (schema v1.0)
```

**Why Option C:**
1. Preserves `runs list` / `runs show` speed and M1–M18 historical `RunRecord` readability.
2. Detects silent sidecar swap, truncation, or accidental corruption via `assertion_meta_sha256` on `RunRecord`.
3. Keeps raw HTTP bodies, headers, cookies, tokens, and candidate source **completely out** of both files.
4. Allows M18 `coverage analyze` to fail closed on missing/corrupt/mismatched sidecars while keeping M4 verdicts intact.

---

## 5. Proposed Data Model & Minimal Schema (Not Yet Implemented)

Minimum fields needed for M18 assertion-strength, traceability, and sufficiency analysis (no raw bodies or headers):

```json
{
  "schema_version": "1.0",
  "run_id": "run_01",
  "workflow_id": "wf-...",
  "spec_id": "SPEC-1",
  "spec_hashes": ["<orig_sha256>", "<norm_sha256>"],
  "assertions": [
    {
      "assertion_id": "AST-1",
      "requirement_id": "REQ-001",
      "invariant_id": null,
      "claim_ref": "expected_outcomes[0]",
      "sequence_id": "SEQ-1",
      "step_id": "step_1",
      "kind": "json_field_equals",
      "json_path": "$.status",
      "var_name": null,
      "header_name": null,
      "baseline_step_id": null,
      "expected_summary": { "type": "string", "op": null, "value_sha256": "...", "is_null": false },
      "verdict": "pass",
      "redacted_placeholder_observed": false,
      "strength": "strong"
    }
  ],
  "sequence_summaries": [
    {
      "sequence_id": "SEQ-1",
      "step_ids": ["step_1"],
      "observed_step_ids": ["step_1"],
      "aborted": false,
      "complete": true
    }
  ],
  "content_sha256": "<canonical_sha256>"
}
```

**Design highlight — `expected_summary`:** Instead of blindly persisting literal expected values (which could inadvertently carry sensitive strings), store `{ "type", "op", "is_null", "value_sha256" }` (plus safe structural fields such as numeric `op` / list length `op` / JSON type name when non-sensitive). Exact `AssertionKind` + `op` + `is_null` is completely sufficient for M18 `classify_assertion_strength(...)` and duplicate detection without storing sensitive literals!

**Additive `RunRecord` fields (optional, defaulted to `None`):**
- `assertion_meta_ref: str | None = None`
- `assertion_meta_sha256: str | None = None`

---

## 6. Storage & Lifecycle Design

1. Extend `OrchestrationResult` with optional `combined_oracle_mapping: OracleMapping | None = None` and `sequence_summaries: tuple[SequenceExecutionSummary, ...] = ()` (compact, redacted step-completion flags — **never** full `ExecutionTrace` bodies).
2. In `VerificationService.run_verification(...)`:
   - Build `AssertionMetadataSidecar` from `combined_oracle_mapping` + `verification_report` + `sequence_summaries`.
   - Validate no forbidden keys, bounded collection counts (`max_assertions`, `max_sequences`, `max_json_bytes`), and compute canonical `content_sha256`.
   - Atomically persist `<run_name>.assertion_meta.json` using existing `save_artifact(..., ArtifactCategory.RUNS, ...)` (reusing symlink/junction/traversal/duplicate-key/atomic-write protections).
   - Store `assertion_meta_ref` and `assertion_meta_sha256` on `RunRecord`, then atomically persist `<run_name>.json`.
   - If sidecar write fails, emit explicit diagnostic warning or fail cleanly without leaving partial state.

---

## 7. Security & Integrity Analysis

- **Excluded data:** Never persists raw HTTP response bodies, request bodies, authorization headers, cookies, tokens, secrets, or candidate source code.
- **No dynamic execution:** Metadata is strictly declarative; candidate code is never imported or executed.
- **Path & filesystem safety:** Reuses `project.storage.save_artifact` / `resolve_contained_path` (`_ARTIFACT_NAME_RE`, `os.lstat` symlink/junction blocking, atomic temp-file replacement).
- **Schema & size bounds:** Strict `schema_version == "1.0"`, duplicate-key rejection, bounded collection counts and byte limit.
- **Integrity vs. authentication caveat:** A canonical **SHA-256 digest detects accidental corruption, truncation, or casual mismatch**, and cross-checking `RunRecord.assertion_meta_sha256` detects naive sidecar replacement. **It does NOT provide cryptographic authentication or tamper resistance against an attacker with write access to the local project directory.**
- **Fail-closed semantics:** Corrupt, oversized, mismatched (`run_id`, `spec_id`, `spec_hashes`, or `content_sha256`), or unsupported-version sidecars are rejected with explicit warnings — never silently reconstructed.

---

## 8. Backward Compatibility Strategy

| Scenario | Behavior |
|---|---|
| Historical M1–M18 `RunRecord` (no `assertion_meta_ref`) | Loads identically; `coverage analyze` reports `strengths(w=0, m=0, s=0)` with explicit unavailable warning |
| Sidecar missing despite `assertion_meta_ref` | Explicit warning; fails closed for assertion metadata; M4 report remains readable |
| Corrupt JSON / bad `schema_version` / newer version | Rejected strictly; explicit error/warning; zero fabricated counts |
| `run_id`, `spec_id`, `spec_hashes`, or SHA-256 mismatch | Rejected; explicit mismatch warning; never joined to wrong spec/run |

---

## 9. M18 Coverage Integration Design

`CoverageService.analyze(...)`:
1. Loads `ExpectedBehaviourSpec` and `RunRecord` (as today).
2. If `record.assertion_meta_ref` is present, loads and strictly validates `<run_name>.assertion_meta.json` (checking `schema_version`, `content_sha256`, `run_id`, `spec_id`, `spec_hashes`, and `record.assertion_meta_sha256`).
3. Feeds persisted assertion entries and compact `sequence_summaries` into `build_coverage_matrix(...)` so CLI-driven `featureguard coverage analyze --spec <spec> --run <run_id>` computes accurate `weak`, `moderate`, and `strong` assertion counts, sequence completeness, and requirement-to-assertion traceability.
4. Keeps M4 verdicts verbatim and static-vs-runtime separation intact.

---

## 10. Testing & Adversarial Validation Plan

- Sidecar round-trip serialization, canonical determinism, and `content_sha256` verification.
- Missing sidecar, corrupt JSON, duplicate JSON keys, oversized payload, unsupported/newer `schema_version`.
- `run_id`, `spec_id`, `spec_hashes`, and `assertion_meta_sha256` mismatch rejection.
- Secret/raw-body exclusion (`response_body`, `headers`, `authorization`, `token`, `<REDACTED>`).
- Path traversal (`../`), symlink, and Windows junction rejection via `project.storage`.
- Atomic write failure handling (no partial sidecar left on disk).
- Historical M1–M18 `RunRecord` backward compatibility.
- Fresh-process CLI E2E: run verification → inspect `runs/<run_id>.assertion_meta.json` → invoke `featureguard --json coverage analyze` → verify non-zero accurate `weak`/`moderate`/`strong` counts and unchanged M4 verdicts.

---

## 11. Proposed M19 Implementation Milestones

| Milestone | Scope |
|---|---|
| **M19.2** | `AssertionMetadataSidecar` immutable models, strict schema v1.0 validation, forbidden-key & SHA-256 integrity helpers, unit tests |
| **M19.3** | Narrow `OrchestrationResult` handoff (`combined_oracle_mapping` + compact `sequence_summaries`) + `VerificationService` atomic sidecar write + optional `RunRecord` reference fields |
| **M19.4** | `CoverageService` sidecar loader, strict cross-validation (`run_id`/`spec_id`/`spec_hashes`/`sha256`), and M18 matrix/strength integration |
| **M19.5** | Fresh-process E2E tests, adversarial security/tamper/mismatch tests, historical `RunRecord` compatibility tests, Ruff & final audit |

---

## 12. Risks & Unresolved Decisions

- **Open Decision 1:** Should `AssertionMetadataSidecar` store safe literal `expected` values for non-sensitive kinds (e.g., `HTTP_STATUS` integer `201`), or always hash them via `value_sha256`? *(Recommended: store only structural metadata + `value_sha256` to eliminate accidental secret persistence.)*
- **Open Decision 2:** When saving a sidecar fails after execution succeeds, should `VerificationService.run_verification` fail the save outright or persist `RunRecord` with `assertion_meta_ref=None` and a diagnostic warning? *(Recommended: fail cleanly before saving `RunRecord` so no half-persisted run is silently accepted.)*
- **Risk — Windows file-naming edge case:** Verify `save_artifact` / `list_artifacts` handle `.assertion_meta.json` cleanly without colliding with run listing (`runs list` must ignore `*.assertion_meta.json` sidecars!).
- **Risk — SHA-256 is not auth:** Must remain clearly documented in code and reports.
