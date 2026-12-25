# SpecTrace M21 — Multi-Run Verification Trend & Regression Diff Architecture

**Status:** Implemented (M21.1–M21.4)  
**Baseline:** `master` @ `7f91cb1e6e9ad3ff48703075ad423535c85eb33d`  
**Package Version:** `0.2.0rc1`

---

## 1. Problem & Design Goals

SpecTrace previously evaluated verification verdicts (M4), assertion strength and evidence sufficiency (M18), and redacted assertion metadata sidecars (M19) for a **single** run at a time. M21 adds a strictly read-only, deterministic comparison engine to answer:

- Did any requirement regress (`pass → fail`) or improve (`fail → pass`)?
- Did assertion strength weaken (`strong → weak`) even when a verdict stayed `pass`?
- Did coverage or evidence sufficiency gain or drop?
- Is any evidence missing, rejected, ambiguous, or incompatible across the two runs?

M21 does **not** prove arbitrary software correctness; it compares persisted, bounded verification evidence produced by M4/M18/M19.

---

## 2. Architecture & Data Flow

```mermaid
flowchart TD
  B["Baseline RunRecord (runs/)"] --> S["VerificationDiffService (read-only)"]
  C["Candidate RunRecord (runs/)"] --> S
  BS["Baseline M19 Sidecar (SHA-256 verified)"] --> S
  CS["Candidate M19 Sidecar (SHA-256 verified)"] --> S
  COV["CoverageService (M18, when --spec supplied)"] --> S
  S --> ID["RunComparisonIdentity (fail-closed spec check)"]
  ID --> M["M21.1 Pure Classifiers (diff_models.py)"]
  M --> R["VerificationDiffReport (frozen, canonical SHA-256)"]
  R --> CLI["featureguard runs diff (text / --json)"]
```

---

## 3. Existing APIs Reused

- **M4 Oracle (`oracle/models.py`):** `OracleVerdictKind`, `RequirementVerificationResult`, `VerificationReport`.
- **M18 Coverage (`coverage/models.py`, `services/coverage_service.py`):** `AssertionStrength`, `CoverageStatus`, `EvidenceSufficiency`, `CoverageService.analyze`, `RequirementCoverageReport`.
- **M19 Traceability (`coverage/assertion_meta.py`):** `AssertionMetadataSidecar`, `PersistedAssertionMeta`, `validate_assertion_meta_ref`, `deserialize_assertion_meta`, `verify_persisted_assertion_strengths`.
- **Project Storage & Services:** `VerificationService.load_run`, `open_project`, `load_artifact`, `resolve_contained_path`.

Zero parallel models, zero duplicated persistence logic, zero new dependencies.

---

## 4. M21.1 Immutable Models (`src/featureguard/coverage/diff_models.py`)

- **Enums:** `VerdictTransitionKind`, `StrengthTransitionKind`, `CoverageChangeKind`.
- **Dataclasses (`frozen=True`):** `RunComparisonIdentity`, `RequirementVerdictDiff`, `AssertionStrengthDiff`, `RequirementCoverageDiff`, `VerificationDiffSummary`, `VerificationDiffReport`.
- **Schema Version:** `VERIFICATION_DIFF_SCHEMA_VERSION = "1.0"`.
- **Derived Summary:** `report.summary` is computed strictly from the underlying diff tuples via `compute_diff_summary(...)`.
- **Deterministic Ordering:** `verdict_diffs` and `coverage_diffs` sorted by `requirement_id`; `strength_diffs` sorted by `(requirement_id, assertion_id)`.

---

## 5. Verdict Transition Classification

| Baseline | Candidate | Comparable? | Result |
|---|---|---|---|
| `PASS` | `FAIL` | Yes | `pass_to_fail` (regression) |
| `FAIL` | `PASS` | Yes | `fail_to_pass` (improvement) |
| Equal non-`None` | Equal non-`None` | Yes | `unchanged` |
| Distinct non-`None` (other) | Distinct non-`None` (other) | Yes | `other_change` (never collapsed) |
| `None` | Present | Yes / No | `new` / `unavailable` |
| Present | `None` | Yes / No | `removed` / `unavailable` |
| `None` | `None` | Any | `unavailable` |

---

## 6. Assertion-Strength Classification

Uses ordinal comparison solely over existing M18/M19 `AssertionStrength` (`weak < moderate < strong`) — no invented numerical scores. Missing M19 sidecars (`sidecars_available=False`) or non-comparable inventories force `unavailable`.

---

## 7. Coverage & Sufficiency Comparison

Preserves the distinction between M18 coverage (`newly_covered` / `coverage_lost`) and sufficiency (`sufficiency_gained` / `sufficiency_lost`). `EvidenceSufficiency` is mapped deterministically (`SUFFICIENT → COVERED`, `PARTIAL → PARTIAL`, `INSUFFICIENT/UNEXERCISED → UNEXERCISED`). Missing coverage evidence (`--spec` omitted, `None`, or `UNKNOWN`) always produces `unavailable` — **never** zero coverage.

---

## 8. Evidence Availability, Inventory Comparability & Fail-Closed Behavior

- **Incompatible specifications (`spec_id` or `spec_hashes` mismatch):** fail closed with `ServiceValidationError`.
- **Missing run / corrupt run:** `ServiceNotFoundError` / `ServiceValidationError`.
- **Missing or rejected M19 sidecar:** `sidecars_available=False`, warning emitted, strength diffs `unavailable`, M4 verdict diff preserved.
- **Incomplete `VerificationReport`:** `inventories_comparable=False`, no fabricated `new`/`removed` transitions.
- **Duplicate IDs (`detect_duplicate_ids`):** `inventories_comparable=False`, duplicate requirement/assertion IDs marked `unavailable` and listed in `duplicate_ids`.

---

## 9. `VerificationDiffService` (`src/featureguard/services/verification_diff_service.py`)

Exposes `diff_runs(project_root, baseline_run_name, candidate_run_name, *, spec_name=None) -> VerificationDiffReport`. Lazily exported from `featureguard.services`. Performs strictly in-memory comparison with zero writes.

---

## 10. CLI Usage & Examples

```powershell
featureguard --project-path .\workspace runs diff run_01 run_02
featureguard --project-path .\workspace runs diff run_01 run_02 --spec spec --json
```

- Exit code `0` for completed comparisons (including those with `unavailable` M18/M19 evidence and warnings).
- Non-zero exit code for missing runs, corrupt runs, incompatible specs, path traversal IDs, or invalid CLI usage.
- Text output shows identities, comparability flags, verdict transitions, strength changes, coverage/sufficiency changes, summary counts, and warnings without leaking absolute filesystem paths.

---

## 11. JSON Serialization & Report Fingerprinting

`--json` emits `VerificationDiffReport.to_dict()` with canonical sorted JSON SHA-256 `content_sha256` (no timestamps or random IDs in the fingerprint). `deserialize_verification_diff(...)` rejects unknown keys and any `content_sha256` mismatch.

---

## 12. Read-Only Guarantees

M21 never modifies, deletes, overwrites, or repairs `runs/`, `requirements/`, `bindings/`, `artifacts/`, `approvals/`, `models/`, or `reports/`.

---

## 13. Security Boundaries

- Run names pass strictly through `VerificationService.load_run` and `resolve_contained_path` (path traversal rejected).
- Zero M2 HTTP execution, zero candidate application launch, zero network access, zero AI-generated verdicts.
- Zero changes to M2, M4, M6, M18, M19, M20, dashboard, `docs/submission/`, or `examples/`.

---

## 14. Known Limitations & Future Opportunities

- Coverage diffing requires `--spec <spec>` because `RunRecord` stores `spec_id`/`spec_hashes` rather than the spec filename.
- Sidecar naming follows M19's `<run_name>.<sha16>.assertion_meta.json` contract.
- Future opportunities: dashboard trend view, multi-run series tracking (>2 runs), and M20→M6 `ActionBinding` draft bridge (proposed M22).
