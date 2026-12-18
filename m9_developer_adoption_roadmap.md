# FeatureGuard M9 — Developer Adoption & Distribution Roadmap

**Baseline:** Commit `63c4c9f` on `master` (FeatureGuard `0.1.0`, M1–M8 complete, Python `>=3.13` / `3.14.3`).

---

## 1. Current Architecture Assessment

FeatureGuard is a **CLI-first modular monolith** with clean separation of concerns:

- **M1–M2 (`config.py`, `safety.py`, `runner/`):** Deterministic, connection-pinned HTTP executor with SSRF/IP guards, response/deadline limits, variable extraction/substitution, and secret redaction.
- **M3 (`requirements/`):** Sectionized requirement extraction (`ExpectedBehaviourSpec`), `SourceSpan` grounding validation, provenance classification (`EXPLICIT`, `INFERRED`, `UNSPECIFIED`, `CONFLICTING`, `CLARIFIED`), and `ClarificationRecord` lifecycle.
- **M4 (`oracle/`):** Independent verdict engine producing authoritative `VerificationReport`s (`pass`, `fail`, `insufficient_evidence`, `blocked_by_spec`, `not_evaluable`).
- **M5 (`code_intel/`):** Defensive static AST and FastAPI/Flask route scanner (advisory only; never executes candidate code).
- **M6 (`stateflow/`, `orchestrator.py`):** Typed `StateModel`, abstract-state simulator, dependency graph, bounded scenario generator, `STRICT_BUNDLE` compiler, and `run_verification_workflow` coordinator.
- **M7 (`llm/`, `explainer/`, `stateflow/enrichment.py`):** Hardened local `OllamaProvider` (`/api/chat`, `/api/tags`), SHA-256-bound `ModelApprovalRecord`, and read-only M7.5B `VerificationExplanation`.
- **M8 (`project/`, `services/`, `cli/`):** Atomic JSON workspace persistence, framework-agnostic application services (`extra="forbid"` Pydantic serialization), and `argparse`-based `featureguard` CLI (`init`, `project`, `doctor`, `requirements`, `model`, `bindings`, `verify`, `runs`, `report`).

---

## 2. Existing Capabilities & Identified Gaps

### What Works Today
- Complete CLI workflow from `featureguard init` through `report export` (JSON and Markdown).
- Editable installation (`pip install -e ".[test]"`) with `featureguard` console entry point.
- 321 collected tests (`319 passed`, `2 skipped`, `0 failed`, `0 DeprecationWarning`s).
- Strict authority boundaries: human approval required for AI-enriched models, explicit `--setup-authorized`, M4 verdict isolation from M7.5B explanations, and zero direct engine imports in `cli/`.

### Identified Gaps Blocking External Developer Adoption
1. **Packaging & Release Hygiene:**
   - Missing `LICENSE` file, PyPI metadata (`authors`, `license`, `urls`, `classifiers`, `keywords`) in `pyproject.toml`, and `featureguard.__version__` export.
   - No `sdist`/`wheel` build + `twine check` + clean-venv install verification.
2. **CI/CD Automation:**
   - No `.github/workflows/` CI pipelines for Windows + Linux across Python `3.13` and `3.14`, build verification, linting (`ruff`), or dependency vulnerability auditing (`pip-audit`).
3. **CLI Onboarding & Ergonomics:**
   - No `featureguard config show` / `config init` command to inspect or initialize `global_config.json` / `featureguard.json` without hand-editing JSON.
   - No scaffolding/template commands (`bindings scaffold`, `requirements review --template`, `model approve --template`) to eliminate manual JSON schema authoring.
   - M5 `code_intel` route discovery is implemented in `src/featureguard/code_intel/` but has **no CLI exposure** (`featureguard code-intel scan` / draft binding suggestions marked `CODE_INTEL_SUGGESTED` + `PENDING_APPROVAL`).
   - `ModelReviewService.modify_candidate` exists in Python but has no CLI subcommand (`model edit` / `model reject`).
4. **Secret Injection Limitation:**
   - `ActionBinding` headers forbid plaintext credentials and require `{{var}}` placeholders, but CLI `verify` has no safe env-var secret-binding resolver for pre-provisioned API keys (only runtime-extracted `{{var}}` works today).
5. **Runnable Example Applications:**
   - No `examples/` directory with real REST applications, sample requirements, bindings, and expected verification outcomes (`PASS`, `FAIL`, `INSUFFICIENT_EVIDENCE`).
6. **Maintenance & Quality Tooling:**
   - `pytest` emits 14 `PytestCollectionWarning`s for `TestSequence` and `TestStep` in `src/featureguard/models.py`.
   - No `CONTRIBUTING.md`, `SECURITY.md`, or schema migration hooks beyond v`1.0`.

---

## 3. Proposed M9.1–M9.7 Milestones

### M9.1 — Distribution & Release Packaging Hardening
- **Scope:** Add `LICENSE`, complete `[project]` PyPI metadata (`authors`, `license`, `urls`, `classifiers`, `keywords`), expose `__version__` in `featureguard/__init__.py`, add `dev` optional-dependencies (`build`, `twine`, `ruff`), and verify clean `python -m build` + `twine check` + wheel install in a fresh isolated venv.
- **Dependencies:** M9.0.
- **Acceptance Criteria:** `python -m build` produces valid `.whl` and `.tar.gz`; `twine check` passes; `featureguard --help` and `featureguard doctor` succeed from an isolated non-editable wheel install.

### M9.2 — GitHub Actions CI/CD & Security Automation
- **Scope:** Add `.github/workflows/ci.yml` testing `ubuntu-latest` and `windows-latest` on Python `3.13` and `3.14` (`pip install -e ".[test]"`, `pytest -W error::DeprecationWarning`, `python -m build`, `twine check`, and wheel smoke test), plus `.github/workflows/security.yml` (`ruff` lint + `pip-audit`). Add `SECURITY.md` and `CONTRIBUTING.md`.
- **Dependencies:** M9.1.
- **Acceptance Criteria:** All CI jobs pass on both Linux and Windows; zero `DeprecationWarning`s; zero high/critical known vulnerabilities in runtime deps.

### M9.3 — Developer Onboarding & CLI Ergonomics (`config`, `scaffold`, `version`)
- **Scope:** Add `featureguard --version`, `featureguard config show` (secret-safe) & `featureguard config init`, and template/scaffold helpers (`requirements review --export-template`, `model approve --export-template`, `bindings init`) so developers never have to hand-write raw JSON schemas from memory.
- **Dependencies:** M9.1.
- **Acceptance Criteria:** A new developer can configure Ollama, scaffold bindings/answers/assessments, and run `init` -> `verify` using only CLI commands.

### M9.4 — Advisory Code Intelligence CLI & Draft Binding Generation
- **Scope:** Expose M5 `code_intel` via `featureguard code-intel scan --source-dir <path>` and `featureguard bindings suggest --source-dir <path>` to propose `CODE_INTEL_SUGGESTED` + `PENDING_APPROVAL` draft bindings for human review. Never auto-approve suggested bindings and never execute candidate code.
- **Dependencies:** M9.3.
- **Acceptance Criteria:** Static FastAPI/Flask routes are discovered safely and emitted as unapproved draft bindings requiring explicit user review/approval before `verify`.

### M9.5 — Runnable Example Applications & Guided Walkthroughs
- **Scope:** Create `examples/` containing three realistic Python REST apps with requirements, bindings, and reproducible scripts:
  1. `examples/orders_api/` (Stateful order creation/cancellation: demonstrates `PASS`, stateful `FAIL`, and `INSUFFICIENT_EVIDENCE`).
  2. `examples/tasks_api/` (Task tracker: demonstrates missing feature / constraint violation `FAIL` and `PARTIALLY_IMPLEMENTED`).
  3. `examples/auth_notes_api/` (Token-authenticated notes API: demonstrates `InitialStateSetup` + `--setup-authorized` + `{{auth_token}}` placeholder).
- **Dependencies:** M9.3.
- **Acceptance Criteria:** Automated integration test verifies all three examples against FeatureGuard CLI end-to-end.

### M9.6 — Secret-Reference Env Binding & Candidate Modification CLI
- **Scope:** Add safe in-memory env-var secret resolution for `{{ENV:VAR_NAME}}` (or `secret_env_refs`) during `verify` (never persisted to `RunRecord`, traces, or reports), plus `featureguard model reject` / `model modify` CLI workflows wrapping `ModelReviewService.modify_candidate`.
- **Dependencies:** M9.3.
- **Acceptance Criteria:** Pre-provisioned API-key targets work without persisting secrets; modified candidates increment `candidate_version` and invalidate prior approvals.

### M9.7 — M9 Final Integration, Pytest Warning Cleanup & Release Candidate Audit
- **Scope:** Resolve `PytestCollectionWarning` on `TestSequence`/`TestStep` (e.g., `__test__ = False` on non-test dataclasses if safe, or test-config hygiene), run full cross-platform regression + security audit + documentation sync, and tag `v0.2.0` release candidate.
- **Dependencies:** M9.1–M9.6.
- **Acceptance Criteria:** Zero test failures, zero `DeprecationWarning`s, clean `pytest` collection, green CI on Windows + Linux, and verified fresh-install walkthrough.

---

## 4. Recommended Implementation Order & Trade-Offs

```text
M9.0 (Audit)
  └── M9.1 (Packaging & Metadata)
        ├── M9.2 (GitHub Actions CI/CD)
        └── M9.3 (CLI Config & Scaffolding)
              ├── M9.4 (Advisory Code-Intel CLI)
              ├── M9.5 (Example REST Apps)
              └── M9.6 (Secret Env-Ref & Model Modify CLI)
                    └── M9.7 (Release Candidate & Final Audit)
```

### Key Risks & Trade-Offs
- **FastAPI/Uvicorn in Runtime Dependencies:** Keeping `fastapi` and `uvicorn` in core `dependencies` simplifies running example apps and M1 API out of the box, at the cost of a slightly larger install footprint for CLI-only users. Making them optional (`[api]`) is possible later if needed.
- **Local-Only AI Requirement:** Keeping `allow_cloud_fallback=False` protects requirement confidentiality, but requires developers to run local Ollama for AI steps; M9.5 examples should include pre-built deterministic/mocked walkthroughs alongside live-Ollama instructions.
- **PytestCollectionWarning:** Adding `__test__ = False` to `TestSequence`/`TestStep` is trivial and safe, avoiding noisy warnings without renaming M2 public contracts.
