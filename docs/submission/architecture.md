# SpecTrace — System Architecture Overview (ESC-1.1)

**Product name:** SpecTrace (repository & package: `FeatureGuard` / `featureguard` `0.2.0rc1`)  
**Core principle:** *"Don't just generate software. Independently verify what it actually does."*

This diagram highlights the strict trust boundaries between:
1. **Advisory Intelligence** (never produces or overrides verification verdicts)
2. **Controlled Execution** (bounded, secret-safe, loopback/SSRF-validated runtime HTTP)
3. **Authoritative Verdict Evaluation** (M4 is the **sole deterministic verdict authority**)
4. **Coverage & Persistent Traceability** (M18 read-only assessment + M19 immutable sidecars)
5. **In-Progress Contract Intelligence (M20)** (uncommitted/upcoming onboarding aid — not part of the frozen submission baseline)

---

## Architecture Diagram

```mermaid
flowchart TB
    subgraph INPUT["User & Project Inputs"]
        REQ["Natural-Language Requirements"]
        SRC["Candidate Python Source Code"]
        APP["Running Candidate REST API (Loopback)"]
        OAPI["OpenAPI 3.0 / 3.1 Spec (M20 In Progress)"]
    end

    subgraph ADVISORY["Advisory Intelligence Layer (Non-Authoritative)"]
        M3["M3: Requirement Intelligence<br/>Grounded ExpectedBehaviourSpec & Clarifications"]
        M5["M5/M10: Static & Deep Code Intelligence<br/>AST, Routes, Call Graph, Data Flow (No Execution)"]
        M6["M6: StateFlow Modelling<br/>StateModel & Bounded Scenarios"]
        M7["M7: Optional Local Ollama AI<br/>Enrichment & Non-Authoritative Explanation"]
        M11["M11: Failure Diagnostics<br/>FailureCase, Localization, Workflow & Comparison"]
        M16["M16/M17: Knowledge & Validation<br/>Project/Shared Memory & Confidence Overlays"]
        M20["M20: OpenAPI Contract Intelligence<br/>(IN PROGRESS — M20.1–M20.6 Local Only)<br/>Parser, Normalizer & Draft Synthesizer"]
    end

    subgraph GATE["Human Review & Safety Gate"]
        APPROVAL["Explicit Human Approval<br/>SHA-256 Fingerprints & ActionBindings<br/>(No Auto-Approval)"]
        M1["M1: Safety Foundation<br/>URL/DNS SSRF Validation & env: Secret Refs"]
    end

    subgraph EXEC["Controlled Execution Layer"]
        M2["M2: Deterministic HTTP Runner<br/>Connection-Pinned httpx, Limits & Redaction<br/>→ ExecutionTrace"]
    end

    subgraph AUTH["Authoritative Verdict Layer (Sole Authority)"]
        M4["M4: Independent Verification Oracle<br/>Deterministic Assertions → VerificationReport<br/>(IMPLEMENTED | PARTIALLY_IMPLEMENTED | MISSING | UNVERIFIED)"]
    end

    subgraph TRACE["Coverage, Traceability & Reporting"]
        M19["M19: Persistent Traceability<br/>Immutable Digest-Addressed AssertionMetadataSidecar"]
        M18["M18: Coverage & Evidence Sufficiency<br/>Assertion Strength (Weak/Moderate/Strong) & Gaps"]
        RPT["M8 CLI & Reports<br/>Sanitized JSON / Markdown Exports & Run History"]
    end

    REQ --> M3
    M3 --> M6
    M7 -. "unreviewed proposals" .-> M6
    M6 --> APPROVAL
    OAPI -. "unapproved drafts" .-> M20
    M20 -. "pending_approval" .-> APPROVAL
    SRC --> M5
    M5 -. "advisory traceability" .-> M18
    M5 -. "advisory context" .-> M11

    APPROVAL --> M1
    M1 --> M2
    M2 <--> APP
    M2 --> M4
    M3 --> M4

    M4 --> M19
    M4 --> M18
    M19 --> M18
    M4 --> M11
    M4 --> RPT
    M18 --> RPT
    M4 -. "read-only context" .-> M7
    M11 -. "sanitized capture" .-> M16
    M16 -. "advisory hints only" .-> M11
    M16 -. "advisory hints only" .-> M18
```

---

## Component Trust & Responsibility Boundaries

| Layer / Module | Trust Role | Key Responsibility | Cannot Do |
|---|---|---|---|
| **M1** Foundation & Safety | Gate | Config precedence, URL/DNS SSRF blocking, secret-reference policy | Execute HTTP requests |
| **M2** HTTP Runner | Controlled Execution | Pinned HTTP sequence execution, timeouts/size caps, secret-safe `ExecutionTrace` redaction | Decide final requirement verdict |
| **M3** Requirement Intelligence | Specification | Grounded `ExpectedBehaviourSpec`, source spans, provenance, clarification records | Inspect candidate code to invent expectations |
| **M4** Verification Oracle | **Sole Verdict Authority** | Evaluates `ExecutionTrace` against `OracleMapping` → authoritative `VerificationReport` | Be overridden by M5/M7/M10/M11/M16/M17/M18/M20 |
| **M5 / M10** Static & Deep Code Intel | Advisory | AST/route scanning, call graph, data flow, execution paths, evidence mapping | Import or execute candidate code; establish pass/fail |
| **M6** StateFlow | Modelling | Typed `StateModel`, abstract simulation, bounded scenario compilation | Auto-approve models or bindings |
| **M7** Local AI (`OllamaProvider`) | Advisory | Optional loopback-only enrichment & read-only `VerificationExplanation` | Bypass human approval or call cloud APIs |
| **M8** Productization & CLI | Interface | Workspace persistence, services, `featureguard` CLI, JSON/Markdown exports | Bypass domain validation |
| **M11** Failure Diagnostics | Advisory | `FailureCase` capture, fault localization, workflow checklist, reproduction prep & run comparison | Auto-run reproduction HTTP requests from CLI |
| **M16 / M17** Knowledge & Validation | Advisory | Project-local/shared memory, sanitization, human-gated promotion, confidence & contradiction overlays | Serve as current runtime evidence |
| **M18** Coverage Engine | Read-Only Assessment | Assertion strength (`WEAK`/`MODERATE`/`STRONG`), evidence sufficiency, gap detection & planning | Mutate M4 verdicts |
| **M19** Persistent Traceability | Integrity Persistence | Immutable SHA-256-addressed `AssertionMetadataSidecar` (`*.assertion_meta.json`) | Persist raw HTTP bodies/secrets |
| **M20** OpenAPI Contract Intel *(in progress)* | Advisory Onboarding | Bounded JSON/YAML parsing, OpenAPI 3.0/3.1 normalization, deterministic draft generation (`pending_approval`) | Auto-execute HTTP or emit verdicts |

---

## Architectural Invariants

1. **Independence:** Expected behaviour comes from requirements and human clarifications (M3), never from candidate source code or candidate-authored tests.
2. **No Silent Approval:** AI proposals (M7), starter binding templates (M8), shared knowledge promotions (M16), and contract drafts (M20) all require explicit human approval.
3. **Sole Verdict Authority:** Only M4 evaluating live M2 runtime observations can produce `IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `MISSING`, or `UNVERIFIED`.
4. **Fail-Closed Integrity:** Corrupted/mismatched M19 sidecars, stale M7 approval fingerprints, or contradictory M20 schemas fail closed with explicit diagnostics.
5. **Zero Mandatory Paid Services:** Every deterministic workflow runs locally offline with free open-source dependencies.
