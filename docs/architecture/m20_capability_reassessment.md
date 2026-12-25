# FeatureGuard M20.1 — Complete Architecture & Capability Reassessment

**Status:** Read-Only Investigation & Roadmap Proposal (No Implementation)  
**Baseline:** `master` @ `e4436146cf9bd00274dc85b00557b19f123189fd` (`e443614`)  
**Release:** `0.2.0rc1`  
**Verified Baseline:** `509 passed, 5 skipped, 212 subtests passed` | Ruff clean | CI #8 & Security #8 passed

---

## 1. Executive Summary

Across **M1–M19**, FeatureGuard has evolved into a **~43,600-line, 14-package** deterministic independent verification framework for Python REST applications. Its strongest engineering achievements are its strict trust boundaries:

- **M4 Oracle** remains the sole deterministic verdict authority.
- **M2 Runner** enforces DNS rebinding/SSRF pinning (`PinnedNetworkBackend`), Unix-socket blocking, and secret redaction.
- **M18–M19** separate assertion strength, coverage, and evidence sufficiency from M4 verdicts and persist tamper-evident digest-addressed sidecars across fresh CLI processes.
- **M16–M17** keep historical knowledge and validation confidence strictly advisory (`hypothesis_only=True`).

**Core strategic finding:** FeatureGuard now has *strong verification infrastructure* (trust boundaries, coverage, diagnostics, memory, traceability), but its **deepest remaining gaps** are in *real-world verification depth* (manual `ActionBindings`/`OracleMapping` authoring friction, no direct database/persistence observation, no concurrency/idempotency runner, narrow Python REST framework coverage) and *intelligent but bounded authoring assistance* (translating specs into executable scenarios/bindings safely).

---

## 2. Source-Verified Subsystem Inventory

| Package | Files | Lines | Maturity | Notes |
|---|---|---|---|---|
| `code_intel` | 13 | 8,985 | Mature | AST index, call graph, data flow, bounded exec paths, 4-tier mapper (FastAPI & Flask) |
| `services` | 17 | 7,042 | Mature | Clean service boundaries, strict versioned serialization, atomic storage |
| `stateflow` | 12 | 6,671 | Mature | Pure `AbstractState` sim, dependency graph, bounded generator, compiler |
| `cli` | 22 | 5,626 | Mature | 15 top-level command groups, `--json`, consistent error codes & help |
| `knowledge` | 13 | 3,444 | Mature | Scoped memory, sanitization, promotion, M17 validation overlay, dedup |
| `coverage` | 7 | 2,340 | Mature | Assertion strength, coverage matrix, gap/redundancy planner, M19 sidecar |
| `diagnostics` | 8 | 2,307 | Mature | Failure capture, localization, workflow, controlled reproduction |
| `oracle` | 4 | 1,936 | Mature | Sole verdict authority, 12 `AssertionKind` values, strict `<REDACTED>` gates |
| `requirements` | 8 | 1,514 | Solid | Sectionizer, atomic reqs, provenance, clarifications |
| `project` | 7 | 1,378 | Solid | Contained workspace storage, symlink/junction blocking, atomic writes |
| `runner` | 6 | 1,215 | Solid | Sequential HTTP runner, pinning, secret resolution & redaction |
| `explainer` | 4 | 700 | Solid | Non-authoritative verdict explanations |
| `llm` | 4 | 436 | Minimal | Local Ollama provider abstraction |
| `api` | 2 | 16 | Stub | Placeholder only; no HTTP service layer |

**Technical debt observed:**
- `services/serialization.py` (~2,214 lines) is monolithic and mixes unrelated domain schemas.
- `orchestrator.py` (~1,817 lines) coordinates too many concerns in one module.
- `api/` is an unused stub.
- M1–M19 documentation and milestone audits are rich, but **no OpenAPI-assisted or auto-drafted binding workflow** reduces onboarding friction.

---

## 3. Intelligence Assessment

| Capability | Current Reality | Where Deterministic Wins vs. AI |
|---|---|---|
| NL requirement decomposition | Rule + optional Ollama extraction (`requirements/`) | AI helps parse prose; human clarifications remain authoritative |
| Ambiguous/contradictory reqs | Explicit `CONFLICTING` / `AMBIGUITY` tracking | Deterministic provenance gating prevents silent assumptions |
| Req-to-code mapping | Lexical + AST + call/data-flow (`code_intel/evidence_mapper.py`) | Deterministic & explainable; weak on synonym-heavy prose |
| Business-logic understanding | Structural only (routes, guards, mutations) | Cannot infer domain invariants not written in spec |
| State & transition modeling | Pure `AbstractState` model (`stateflow/`) | Strong once modeled; initial authoring/approval is manual |
| Assertion generation | M6/M4 deterministic bindings; 12 `AssertionKind`s | Deterministic execution far more trustworthy than LLM assertions |
| Failure explanation | M11 deterministic localization + optional Ollama | M11 rules give exact citations; AI adds plain-English prose |
| Knowledge retrieval | Token/tag scoring + M17 validation overlay | Deterministic, safe, zero hallucination |

---

## 4. Verification Capability Matrix

| Category | Status | Notes |
|---|---|---|
| CRUD REST APIs (FastAPI/Flask) | **Supported & reliably verified** | Demonstrated on Student Management `complete` vs `intentionally_imperfect` |
| Multi-step sequential workflows | **Supported & reliably verified** | `TestSequence` + variable extraction + `STATE_DELTA_CHECK` |
| Input validation & 4xx error handling | **Supported** | Requires explicit negative scenarios/assertions in mapping |
| Stateful transitions (HTTP-observable) | **Partially supported** | Verifiable via chained requests; no direct DB inspection |
| Auth / RBAC flows | **Manual config only** | Secret-reference injection works (`M9.6`), no built-in role matrix |
| Database-backed persistence checks | **Not currently supported** | HTTP black-box only (no read-only DB snapshot/diff oracle) |
| Concurrency / race conditions | **Not currently supported** | `runner/executor.py` is strictly sequential |
| Idempotency / replay checks | **Partially supported** | Manual repeated-step sequences + `STATE_DELTA_CHECK(unchanged)` |
| External API integrations / webhooks | **Not currently supported** | Outbound mocking/webhook capture absent |
| Background tasks / queues | **Not currently supported** | Async job completion polling not first-class |

---

## 5. Framework & Platform Limitations

- **FastAPI & Flask:** First-class static route discovery (`code_intel/framework_routes.py`); dynamic/factory-registered routes can remain unresolved.
- **Django / DRF:** Not recognized statically; runtime HTTP verification works manually via `ActionBindings`.
- **Node.js / Express / NestJS & Java Spring Boot:** Runtime HTTP black-box verification works *without* static analysis if bindings are authored; static code intelligence is strictly Python AST.
- **Frontend / UI / Microservices:** Out of scope for HTTP sequence runner (would require browser/distributed-trace adapters).

**Practical expansion path:** Ingesting **OpenAPI 3.x specs** gives framework-agnostic route/schema discovery across FastAPI, Flask, DRF, Express, NestJS, and Spring Boot *without* writing 5 new AST parsers!

---

## 6. Reliability, Security & Performance Risks (Ranked)

| Severity | Risk | Current Mitigation |
|---|---|---|
| **HIGH** | **Manual binding/mapping friction** causes developers to author weak status-only tests | M18 detects `WEAK` checks, does not draft stronger ones yet |
| **HIGH** | **Black-box persistence blind spot** (cannot verify DB state beyond HTTP responses) | Chained follow-up `GET` checks only |
| **MEDIUM** | **No cryptographic authentication on local artifacts** (SHA-256 detects corruption, not local tampering) | Documented explicitly in M17 & M19 |
| **MEDIUM** | **No concurrency/race-condition testing** | Sequential runner guarantees determinism |
| **MEDIUM** | **Large-project scalability** (`orchestrator.py`, `code_intel` AST bounds, linear knowledge scan) | Bounded limits prevent DoS, may truncate on large repos |
| **LOW** | **Single corrupt observation JSON file** skips item's observations in M17 `ValidationOverlayStore` | Safely degrades with warning |
| **LOW** | **`api/` stub & monolithic `serialization.py`** increase maintenance friction | Deferred refactor |

*Strong existing protections (adequate today):* DNS/SSRF pinning (`runner/pinning.py`), symlink/junction blocking (`project/storage.py`), secret resolution/redaction (`runner/secrets.py`), duplicate-key rejection, and strict M4 verdict isolation.

---

## 7. Comparison of Three Development Directions

| Criterion | Direction A: Greater Intelligence | Direction B: Stronger Verification | Direction C: Broader Platform Support |
|---|---|---|---|
| **Technical difficulty** | High | Medium–High | Medium (via OpenAPI) / High (via AST) |
| **Research / Academic value** | High | **Very High** | Medium |
| **Architectural impact** | Medium | **High** | Medium |
| **Hallucination / trust risk** | High (must gate behind humans) | **Low (deterministic)** | Low |
| **Implementation effort** | High | Medium | Medium |

**Recommended sequence:** **Direction B first (OpenAPI-assisted binding/assertion drafting + idempotency/auth verification + multi-run regression diffing)**, followed by targeted **Direction C (OpenAPI 3.x contract discovery for any REST stack)**, then bounded **Direction A (AI-assisted draft proposals always human-approved & M4-verified)**.

---

## 8. Top 10 Unsolved Problems

1. **High onboarding friction authoring `ActionBindings` & `OracleMapping`** *(Architecture)* → OpenAPI 3.x ingestion + deterministic draft generator (always `pending_approval`).
2. **No automated negative/boundary scenario synthesis from schemas** *(Architecture)* → Derive draft negative payloads from OpenAPI constraints (`required`, `minLength`, `minimum`, `enum`).
3. **No multi-run regression/coverage trend comparison** *(Enhancement)* → Compare consecutive `RunRecord` + `AssertionMetadataSidecar` + `CoverageMatrix` artifacts.
4. **No first-class Auth/RBAC verification matrix** *(Architecture)* → Role-scoped secret refs + unauthorized/forbidden probe templates.
5. **No OpenAPI/contract-level cross-framework discovery** *(Architecture)* → Framework-neutral OpenAPI 3.x adapter unlocking DRF/Express/Spring Boot.
6. **Monolithic `orchestrator.py` and `services/serialization.py`** *(Tech debt)* → Split into focused cohesive modules with zero behavior change.
7. **No concurrency / idempotency probe mode** *(Enhancement)* → Opt-in deterministic double-submit / conflict check helper.
8. **No per-file fault isolation in `ValidationOverlayStore.list_observations`** *(Reliability)* → Skip only the corrupt observation file with explicit warning.
9. **No read-only DB/persistence verification plugin contract** *(Enhancement)* → Optional read-only state-assertion adapter.
10. **No Web/REST API wrapper (`api/` is a 16-LOC stub)** *(Enhancement)* → Optional FastAPI wrapper over existing `services/` if UI integration is needed.

---

## 9. Proposed Roadmap (M20–M25)

| Milestone | Objective | Core Deliverables | Key Risk |
|---|---|---|---|
| **M20** | **OpenAPI 3.x Contract Ingestion & Draft Binding/Assertion Synthesis** | `contracts/openapi.py`, schema parser, draft `ActionBindings` (`pending_approval`) + draft M18-strong assertions; unlocks Express/DRF/Spring Boot discovery | Over-trusting stale OpenAPI specs (keep human approval mandatory) |
| **M21** | **Schema-Driven Negative & Boundary Test Drafting** | Deterministic invalid/boundary payload generator from OpenAPI constraints (missing required, wrong type, min/max violations) | Accidental mutation of production targets (reuse URL safety gates) |
| **M22** | **Multi-Run Verification Trend & Regression Diff Engine** | Compare two runs (`RunRecord` + M19 sidecars + M18 coverage): new failures, fixed requirements, assertion-strength regressions, newly unexercised claims | Missing sidecars on legacy runs (mark `UNAVAILABLE`) |
| **M23** | **Auth/RBAC & Idempotency Verification Templates** | Opt-in role matrix (unauth/wrong-role/valid-role) + deterministic replay/idempotency probes using M9.6 secret refs | Credential leakage (reuse `redact_headers` & secret maps) |
| **M24** | **Architecture Refactor & Resilience Hardening** | Decompose `serialization.py` & `orchestrator.py`; per-file fault isolation in `ValidationOverlayStore.list_observations`; `reopen_contradiction` dedicated enum action | Accidental regression (protected by 509+ test suite) |
| **M25** | **Academic & Release Packaging Closure (`1.0.0rc1`)** | Consolidated benchmark report across complete/imperfect/multi-framework apps, updated docs, clean wheel/CI/security sign-off | Scope creep (strictly closure-only) |

---

## 10. Source-Verified vs. Proposed Summary

- **Source-verified:** Package counts/LOC, `RunRecord`/`AssertionMetadataSidecar` contracts, `PinnedNetworkBackend` SSRF pinning, 12 `AssertionKind`s, FastAPI/Flask-only static route recognition, `api/` 16-LOC stub, `509 passed, 5 skipped, 212 subtests`.
- **Proposed (not yet implemented):** OpenAPI ingestion, schema-driven negative/boundary drafting, multi-run regression diffing, RBAC/idempotency templates, and `serialization.py`/`orchestrator.py` decomposition.
