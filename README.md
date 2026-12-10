# FeatureGuard

**FeatureGuard: An Independent AI-Powered Framework for Requirement Traceability, Adversarial Testing and Stateful Functional Verification of AI-Generated Software.**

## Overview

FeatureGuard independently verifies whether an AI-generated software application actually satisfies its original natural-language requirements. Rather than relying solely on isolated unit tests or self-reported checks, FeatureGuard evaluates end-to-end functional behavior against stated specifications.

## Primary Objectives

- **Requirement Traceability:** Map natural-language requirements directly to executable verification scenarios and observed application behavior.
- **Adversarial Testing:** Probe edge cases, invalid inputs, and boundary conditions to uncover hidden regressions or unfulfilled constraints.
- **Stateful Functional Verification:** Validate multi-step workflows and state transitions across features rather than testing endpoints in isolation.

## Planned Capability: StateFlow Intelligence

FeatureGuard's distinguishing capability is **StateFlow Intelligence** — requirement-derived state modelling and cross-feature, multi-step sequence testing designed to detect bugs that ordinary individual feature tests miss.

## Initial MVP Scope

The initial Minimum Viable Product (MVP) focuses on **Python REST applications**.

## Planned Development Technology Stack

- **Language:** Python (`>=3.13`)
- **Testing & Verification:** `pytest` (test discovery configured under `tests/`)
- **Target Ecosystem (MVP):** Python REST API frameworks and HTTP client/testing tooling (to be added in subsequent stages)
- **AI & UI Layers:** Planned integration for requirement parsing, state modelling, and interactive reporting (to be finalized in later stages)

## Current Development Status

- **M1 (Foundation & API Skeleton):** Minimal FastAPI app (`GET /health`), configuration management, and URL/IP safety foundation.
- **M2 (Deterministic HTTP Verification Runner):** Connection-pinned HTTP sequence executor (`httpx`/`httpcore`), variable substitution/extraction, response/deadline limits, and secret-safe `ExecutionTrace` redaction.
- **M3 (Requirement Intelligence):** Provider-neutral LLM abstraction (local `OllamaProvider`), deterministic sectionization, grounded requirement extraction, provenance tracking, and immutable clarification lifecycle.
- **Planned (M4–M6):** Independent Verification Oracle (M4), static Code Intelligence (M5), and StateFlow Intelligence (M6).

## Requirement Intelligence (M3)

- **Purpose:** Convert the user's original plain-text or Markdown requirements into structured `ExpectedBehaviourSpec` models without reading or being influenced by candidate application code.
- **Pipeline:** Normalize line endings → compute SHA-256 hashes (exact original + normalized) → sectionize Markdown/plain text → extract candidate atomic requirements via `LLMProvider` → resolve section-scoped `SourceSpan`s → run deterministic `validate_spec` → optionally apply user answers via `apply_clarifications`.
- **Provenance Classifications:** Every claim is tagged as `EXPLICIT`, `INFERRED`, `UNSPECIFIED`, `CONFLICTING`, or `CLARIFIED`. Only `EXPLICIT` (with a verified `SourceSpan`) and user-`CLARIFIED` claims are authoritative; `INFERRED` claims never silently authorize `CLEAR` status.
- **Source-Grounding Limitations:** Substring matching proves only that an excerpt occurs at the referenced character/line offsets; it does **not** prove semantic entailment. Repeated identical excerpts within a single section are rejected as ambiguous.
- **Clarification Lifecycle:** `apply_clarifications` records `ClarificationRecord` history and promotes only targeted claims without mutating the original specification or source hashes.
- **Local LLM Provider Strategy:** `OllamaProvider` targets explicit local loopback IP endpoints (`127.0.0.1` / `::1`) via `httpx`. `allow_cloud_fallback` is disabled by default so local specifications are never silently routed to cloud providers.
