# FeatureGuard M18 — Verification Coverage, Assertion Strength & Evidence-Sufficiency Engine

**Status:** Architecture Specification (M18.1 — Design Only; No Implementation)  
**Baseline:** `master` @ `2ef7b8d25b9423aff0095307eaddb7e73d54535b`  
**Package Version:** `0.2.0rc1`  
**Governing Principle:** *"Don't just generate software. Independently verify what it actually does."*

---

## 1. Core Architecture & Trust Chain

M18 adds a **read-only, deterministic coverage and evidence-sufficiency layer** on top of M2–M17 without changing M4's role as the sole verification verdict authority.

```text
Natural-Language Requirement
  → AtomicRequirement (M3)                    [Authoritative spec input]
    → Claim (EXPLICIT / CLARIFIED) (M3)       [Authoritative claim]
      → Static Code Mapping (M5 / M10)        [Advisory only; Tier ≤ 3]
        → StateFlow Transition (M6)           [Abstract model; non-runtime]
          → ValidatedScenario (M6)            [Deterministic test plan]
            → TestStep (M2)                   [HTTP request contract]
              → OracleAssertion (M4)          [Deterministic check definition]
                → StepObservation (M2)        [Factual runtime observation]
                  → VerificationReport (M4)   [SOLE VERDICT AUTHORITY]
                    → CoverageMatrix (M18)    [Advisory coverage & sufficiency]
```

### Component Responsibilities & Trust Boundaries

| Component | Module | Responsibility | Trust Level |
|---|---|---|---|
| M3 Spec / Claims | `requirements/models.py` | Authoritative requirement & claim provenance | Authoritative (Input) |
| M5 / M10 Code Intel | `code_intel/evidence_mapper.py` | Static routes, call graph, data flow, possible paths | **Advisory only** (never runtime proof) |
| M6 StateFlow | `stateflow/generator.py` | State transitions, dependencies, bounded scenarios | Model / Plan (non-runtime) |
| M2 Runner | `runner/executor.py`, `models.py` | Controlled HTTP execution & redacted `StepObservation` | Factual Runtime Evidence |
| M4 Oracle | `oracle/evaluator.py`, `oracle/models.py` | Deterministic assertion evaluation & verdicts | **Sole Verdict Authority** |
| M16 / M17 Knowledge | `knowledge/` | Historical patterns & calibrated reliability | **Advisory / Hypothesis only** |
| **M18 Coverage** | `coverage/` *(new)* | Assertion strength, coverage taxonomy, sufficiency, gap/redundancy analysis | **Advisory Quality Assessment** |

**Hard Invariants:**
1. M18 **never** modifies, upgrades, or downgrades any M4 `OracleVerdictKind` or `ImplementationStatus`.
2. Static analysis (M5/M10) **never** counts as runtime-exercised or verified coverage.
3. Historical knowledge (M16/M17) **never** counts as current project evidence or coverage.
4. M18 **never** executes candidate code or modifies candidate source files.

---

## 2. Three Independent Dimensions (Never Collapsed)

M18 intentionally keeps three orthogonal dimensions separate instead of collapsing them into one opaque score:

### A. Assertion Strength (`AssertionStrength`)
Measures **how much a single assertion proves** based on assertion semantics (not count):

- **`WEAK`**: Presence/status checks alone (`HTTP_STATUS`, `JSON_FIELD_EXISTS`, `EXTRACTED_VAR_EXISTS`).
- **`MODERATE`**: Content or structural checks (`JSON_FIELD_NOT_EMPTY`, `BODY_CONTAINS`, `JSON_FIELD_TYPE`, `JSON_FIELD_NOT_EQUALS`, `LIST_LENGTH`, `RESPONSE_HEADER_EQUALS`).
- **`STRONG`**: Exact value, boundary, or cross-step behavioral checks (`JSON_FIELD_EQUALS`, `NUMERIC_COMPARE`, `STATE_DELTA_CHECK`, or a negative-case assertion explicitly paired with a precondition violation).

### B. Verification Coverage (Multi-Dimensional)
Measures **what was actually exercised at runtime** across distinct dimensions (Section 4). Each dimension tracks exact counts (`exercised`, `partial`, `unexercised`, `unknown`) and explicit evidence IDs (`sequence_id`, `step_id`, `assertion_id`).

### C. Evidence Sufficiency (`EvidenceSufficiency`)
Measures **whether current runtime evidence adequately exercises a requirement**:

- **`SUFFICIENT`**: Every authoritative claim has ≥1 passing runtime assertion, no required claim is unmapped/unexercised, no `INSUFFICIENT_EVIDENCE` / `<REDACTED>` block exists on a target claim, assertion strength meets the claim's minimum class (e.g., mutation/value claims cannot be satisfied by `WEAK` status-only checks alone), and required negative/boundary cases (when explicitly specified by M3) are exercised.
- **`PARTIAL`**: Some authoritative claims are exercised with passing runtime evidence, **or** all claims have runtime assertions that are `WEAK` where stronger behavioral evidence is expected, **or** specified negative/boundary transitions remain unexercised.
- **`INSUFFICIENT`**: Runtime execution occurred, but assertions were blocked by `<REDACTED>` placeholders, aborted/incomplete traces, `INSUFFICIENT_EVIDENCE`, or missing target observations.
- **`UNEXERCISED`**: Zero runtime observations are linked to the requirement (even if M10 static analysis maps code to it).

> **Key Rule:** A single `STRONG` assertion on one claim **must NOT** automatically mark a multi-claim requirement `SUFFICIENT`.

---

## 3. M4 Compatibility & Co-Presentation

M4 remains the sole verdict authority. In CLI output and JSON/Markdown reports, M4 verdicts and M18 assessments are always rendered as separate, labeled fields:

```json
{
  "requirement_id": "REQ-003",
  "m4_verdict": "pass",
  "m4_implementation_status": "implemented",
  "m18_coverage": {
    "evidence_sufficiency": "partial",
    "assertion_strength_summary": { "weak": 1, "moderate": 0, "strong": 0 },
    "unexercised_claims": ["expected_outcomes[1]"],
    "advisory_note": "M4 PASS reflects mapped assertions only; M18 PARTIAL indicates weak/incomplete coverage."
  }
}
```

**Human-readable presentation example:**
```text
REQ-003  M4 Verdict: PASS (implemented)   |   M18 Sufficiency: PARTIAL
  Reason: Only HTTP_STATUS assertion (WEAK) verified; post-delete state mutation claim unexercised.
```

---

## 4. Coverage Taxonomy

| Dimension | Covered | Partially Covered | Unexercised | Required Evidence | Never Counts as Coverage |
|---|---|---|---|---|---|
| **Atomic Claim** | ≥1 non-redacted passing/failing runtime assertion mapped to `claim_ref` | Mapped only to `WEAK` check on a value/mutation claim | No mapped runtime assertion | `AssertionResult` + `EvidenceCitation` | Static code match, M16/M17 hint |
| **Requirement** | All authoritative claims covered + no `INSUFFICIENT_EVIDENCE` | Subset of claims covered | Zero claims exercised | `RequirementVerificationResult` | Static Tier 1–3 evidence alone |
| **Scenario** | All steps executed in order, not aborted | Trace started but aborted/incomplete | No `ExecutionTrace` | Complete `ExecutionTrace` | Unexecuted `ValidatedScenario` |
| **State Transition** | Transition executed with pre/post runtime observation | Request executed without post-state check | Never executed | `StepObservation` linked to transition | Pure `AbstractState` simulation |
| **Negative Case** | Precondition-violating / error-path scenario executed with status + error check | Status-only negative check | No negative scenario executed | Runtime error-path `ExecutionTrace` | Static validation `if` statement |
| **Boundary Condition** | Explicit boundary value tested at runtime | Nominal value tested, boundary skipped | No boundary assertion | Runtime `NUMERIC_COMPARE` / `LIST_LENGTH` / exact boundary trace | Static comparison expression |
| **Static Path vs. Runtime Path** | Marked `RUNTIME_EXERCISED` only if a linked route/step executed | Route executed, specific branch **unproven** (`UNKNOWN`) | `STATIC_ONLY_UNEXERCISED` | Actual `StepObservation` for the route | Claiming internal branch execution without instrumentation |

> **Honesty Constraint:** Without candidate-code coverage instrumentation (which M18 prohibits to avoid arbitrary execution), FeatureGuard reports **route/scenario-level runtime exercise** vs. **static-only unexercised paths** — it **must NOT** claim true Python line/branch execution coverage.

---

## 5. Proposed Additive `AssertionKind` Extensions

Inspecting the actual existing models:
- `src/featureguard/oracle/models.py` (`AssertionKind`, lines 78–87) currently defines 6 kinds: `HTTP_STATUS`, `JSON_FIELD_EXISTS`, `JSON_FIELD_EQUALS`, `JSON_FIELD_NOT_EMPTY`, `BODY_CONTAINS`, `EXTRACTED_VAR_EXISTS`.
- `src/featureguard/models.py` (`StepObservation`, lines 56–66) currently contains: `step_id`, `request_summary`, `status_code`, `response_body`, `latency_ms`, `extracted_vars`, `error`, `status_matched`. It does **not** currently store `response_headers`.

| Proposed `AssertionKind` | Input Schema | Expected Semantics | Missing / Null / Type Mismatch | Requires Runner Change? | Secret Safety |
|---|---|---|---|---|---|
| `JSON_FIELD_NOT_EQUALS` | `json_path`, `expected` (not `<REDACTED>`) | Strict JSON inequality (`not _strict_equals`) | Missing → `FAIL`; `null` compared strictly | **No** (uses `response_body`) | Rejects `<REDACTED>` literal; redacted actual → `INSUFFICIENT_EVIDENCE` |
| `JSON_FIELD_TYPE` | `json_path`, `expected` ∈ `{string, integer, number, boolean, array, object, null}` | Strict JSON type check (bool ≠ int) | Missing → `FAIL`; wrong type → `FAIL` | **No** (uses `response_body`) | Type only, never logs raw value |
| `NUMERIC_COMPARE` | `json_path`, `expected` (`{"op": "gt\|gte\|lt\|lte", "value": int\|float}`) | Numeric ordering; rejects `bool` | Missing/non-numeric/`bool` → `FAIL` | **No** (uses `response_body`) | Emits comparison outcome & bounds, not secret body |
| `LIST_LENGTH` | `json_path`, `expected` (`{"op": "eq\|gte\|lte\|gt\|lt", "value": int}`) | Length check on JSON list | Missing/non-list → `FAIL` | **No** (uses `response_body`) | Emits count only, never elements |
| `RESPONSE_HEADER_EQUALS` | `header_name` (via `json_path` or dedicated optional field), `expected` (not `<REDACTED>`) | Case-insensitive header name match, exact value | Missing → `FAIL`; `<REDACTED>` actual → `INSUFFICIENT_EVIDENCE` | **Yes (narrow additive):** add `response_headers: dict[str, str] = field(default_factory=dict)` to `StepObservation`, always sanitized by `redact_headers()` | Sensitive headers remain `<REDACTED>` |
| `STATE_DELTA_CHECK` | `sequence_id`, `step_id` (post-step), `baseline_step_id`, `json_path` or `var_name`, `expected` (`{"op": "changed\|unchanged\|incremented\|decremented"}`) | Compares value across two ordered steps in the same `ExecutionTrace` | Either step missing/redacted → `INSUFFICIENT_EVIDENCE` | **No** (uses ordered `ExecutionTrace.observations`) | Compares derived delta; never persists raw values |

All existing 6 `AssertionKind` values and serialized `OracleMapping` / `VerificationReport` schemas remain 100% backward-compatible.

---

## 6. Deterministic Assertion Quality Analysis (`assertion_quality.py`)

Classification is purely rule-based (zero AI scores):

1. **Status-only detection:** A claim or requirement whose target assertions are exclusively `HTTP_STATUS` is flagged `WEAK` (`reason="status_only_check"`).
2. **Payload & structure detection:** `JSON_FIELD_EXISTS` / `EXTRACTED_VAR_EXISTS` → `WEAK`; `JSON_FIELD_NOT_EMPTY`, `BODY_CONTAINS`, `JSON_FIELD_TYPE`, `JSON_FIELD_NOT_EQUALS`, `LIST_LENGTH`, `RESPONSE_HEADER_EQUALS` → `MODERATE`.
3. **Exact value, boundary, and state-transition detection:** `JSON_FIELD_EQUALS`, `NUMERIC_COMPARE`, `STATE_DELTA_CHECK` → `STRONG`.
4. **Negative-case recognition:** Assertion bound to a precondition-violation/error-path scenario checking expected 4xx status (and ideally error message/field) is labeled `is_negative_case=True`.
5. **Redundancy detection:** Two assertions with the same `(sequence_id, step_id, kind, json_path/var_name, expected)` are flagged as exact duplicates; an `HTTP_STATUS` or `JSON_FIELD_EXISTS` on the same `(step_id, json_path)` covered by `JSON_FIELD_EQUALS` is flagged as *subsumed*.

---

## 7. Unified Requirement-to-Evidence Matrix (`matrix.py`)

Read-only join across:
- M3 `ExpectedBehaviourSpec` (authoritative claims)
- M5 / M10 `EvidenceMappingReport` & `ExecutionPathReport` (static advisory links)
- M6 `StateModel` & `ScenarioGenerationResult` (transitions & planned scenarios)
- M4 `VerificationReport` & `OracleMapping` (runtime assertions & verdicts)
- M2 `ExecutionTrace` list (observed step execution)

**Stable IDs:** Deterministic SHA-256 prefixes over canonical sorted keys (e.g., `cov-<12hex>` for `CoverageMatrix`, `gap-<12hex>` for `CoverageGap`).  
**Missing/unknown links:** Explicitly recorded as `UNKNOWN` or `UNEXERCISED` — never inferred or fabricated.  
**Static vs. Runtime:** Every link carries an explicit `EvidenceLayer` (`STATIC_ADVISORY` vs. `RUNTIME_OBSERVED`).

---

## 8. Scenario Planning & Advisory M16/M17 Integration (`planner.py`)

- **Missing-scenario detection:** Emits a bounded `CoverageGap` for each unexercised claim, transition, static-only route, negative case, or boundary condition.
- **Redundant-scenario detection:** Computes each scenario's *marginal coverage gain* (new claims + transitions + boundary/negative categories not already covered by higher-ranked scenarios). Scenarios with `0` marginal gain are flagged as redundant.
- **Deterministic prioritization:** Ranks by `(unexercised_authoritative_claims desc, negative_or_boundary_bonus desc, dependency_coverage desc, scenario_id asc)`.
- **Advisory M16/M17 hints:** Optionally attaches validated historical defect-pattern hints via `retrieve_with_validation(...)` (e.g., recommending a follow-up `GET 404` check after `DELETE 204`). Hints carry `hypothesis_only=True`, exclude `REJECTED`/`DISPUTED`/`STALE` items by default, and **never** alter M4 verdicts or count as executed coverage.

---

## 9. Module Architecture

```text
src/featureguard/coverage/
  __init__.py            # Public exports
  config.py              # CoverageLimits, SufficiencyThresholds
  models.py              # Immutable dataclasses & schema_version="1.0" serialization
  assertion_quality.py   # Deterministic AssertionStrength & redundancy rules
  matrix.py              # Read-only CoverageMatrix builder (M3/M4/M5/M6/M10)
  planner.py             # Gap detection, marginal gain, advisory M16/M17 hints

src/featureguard/services/
  coverage_service.py    # Thin orchestration service & workspace persistence

src/featureguard/cli/commands/
  coverage.py            # Thin CLI handlers delegating to CoverageService
```

**Dependency direction (strictly acyclic):**
`coverage/` depends only on `requirements/`, `oracle/`, `stateflow/`, `code_intel/`, `knowledge/` (optional read-only), and `models.py`. It never imports `cli/` or executes `runner/`.

---

## 10. CLI & Reporting Design

Under a new top-level command group `featureguard coverage`:

- `featureguard coverage analyze --spec <spec> --run <run_id> [--source <src>] [--use-memory] [--format text|json|markdown] [--out <path>] [--overwrite]`
- `featureguard coverage gaps --spec <spec> --run <run_id> [--source <src>] [--use-memory]`
- `featureguard coverage report <coverage_id> --format json|markdown [--out <path>]`

All commands:
- Support `--json` and human-readable output with explicit `Examples:` in `--help`.
- Distinguish M4 verdicts from M18 sufficiency and static evidence from runtime evidence.
- Never fabricate missing artifacts; missing specs/runs exit with clear non-zero errors; missing optional `--source` simply reports static-path linkage as `UNKNOWN`.

---

## 11. Security & Resource Limits

- **No arbitrary execution:** Pure static/artifact evaluation.
- **No source modification:** Read-only over candidate source and existing M1–M17 artifacts.
- **No secret/raw-body persistence:** Stores IDs, claim refs, assertion kinds, strengths, counts, and bounded summaries only — never raw response bodies, headers, or credentials.
- **Project containment:** Output writes reuse workspace path-containment and atomic temp-file replacement.
- **Bounded resources (`CoverageLimits`):** `max_claims`, `max_scenarios`, `max_gaps`, `max_json_bytes`, `max_report_chars` with explicit `truncated=True` flags when exceeded.
- **Corrupt/missing artifact safety:** Strict schema version checks; unreadable optional artifacts produce explicit warnings and `UNKNOWN` status rather than silent defaults.

---

## 12. Testing Strategy

1. **Weak status-only assertions:** Verify `HTTP_STATUS == 200` alone yields `AssertionStrength.WEAK` and `EvidenceSufficiency.PARTIAL` even when M4 verdict is `PASS`.
2. **Strong state-transition assertions:** Verify `JSON_FIELD_EQUALS` / `STATE_DELTA_CHECK` yield `STRONG` and satisfy sufficiency when all authoritative claims are covered.
3. **Multi-claim non-collapse:** Verify one `STRONG` assertion on 1 of 3 claims yields `PARTIAL`, never `SUFFICIENT`.
4. **Missing negative & boundary cases:** Verify unexercised specified error/boundary claims produce deterministic `CoverageGap` entries.
5. **Redundant scenarios:** Verify duplicate or subsumed scenarios report `marginal_gain == 0`.
6. **Static-only paths:** Verify M10-mapped routes without `ExecutionTrace` remain `UNEXERCISED` / `STATIC_ONLY_UNEXERCISED`.
7. **M16/M17 advisory hints:** Verify hints annotate planning priority with `hypothesis_only=True` and never count as coverage.
8. **Student Management E2E:** Compare `complete` vs. `intentionally_imperfect` examples and confirm M18 highlights missing/weak checks cleanly.
9. **M4 verdict invariance:** Confirm identical `OracleVerdictKind` and `ImplementationStatus` outputs with and without M18 / `--use-memory`.

---

## 13. Refined Milestone Breakdown (M18.2–M18.8)

| Milestone | Deliverables | Dependencies | Expected Files | Risks |
|---|---|---|---|---|
| **M18.2** | `CoverageLimits`, `SufficiencyThresholds`, immutable models, schema v1.0 serialization | M18.1 | `coverage/__init__.py`, `coverage/config.py`, `coverage/models.py`, `tests/unit/test_coverage_models.py` | Schema bloat — keep minimal |
| **M18.3** | Additive M4 `AssertionKind` extensions + narrow `StepObservation.response_headers` (redacted) | M18.2 | `models.py`, `runner/executor.py`, `oracle/models.py`, `oracle/evaluator.py`, unit tests | Redaction leaks — enforce `<REDACTED>` gates |
| **M18.4** | Deterministic assertion-strength & redundancy analyzer | M18.2–M18.3 | `coverage/assertion_quality.py`, `tests/unit/test_assertion_quality.py` | Over-rigid classification — keep rule-based & documented |
| **M18.5** | Unified read-only `CoverageMatrix` builder | M18.2, M18.4 | `coverage/matrix.py`, `tests/unit/test_coverage_matrix.py` | Optional missing artifacts — mark `UNKNOWN` |
| **M18.6** | Gap detector, marginal-gain redundancy, advisory M16/M17 planner | M18.5 | `coverage/planner.py`, `tests/unit/test_coverage_planner.py` | Advisory leakage into evidence — tag `hypothesis_only=True` |
| **M18.7** | `CoverageService`, CLI `featureguard coverage {analyze,gaps,report}`, JSON/MD export | M18.5–M18.6 | `services/coverage_service.py`, `cli/commands/coverage.py`, `cli/parser.py`, `cli/main.py`, CLI tests | CLI group test assertions in `test_cli_help.py` |
| **M18.8** | Student Management E2E, adversarial tests, Ruff, M4 invariance, final audit | M18.7 | `tests/integration/test_m18_coverage_e2e.py` | None beyond integration edge cases |
