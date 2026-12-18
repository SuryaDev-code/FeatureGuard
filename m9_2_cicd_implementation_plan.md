# FeatureGuard — M9.2 CI/CD Architecture and Implementation Plan

**Status:** Design & Plan Only (no workflows, governance docs, code, or dependency changes implemented).  
**Repository:** `https://github.com/SuryaDev-code/FeatureGuard`  
**Committed Baseline:** `63c4c9f29ba2fe585cd07eea426dcb3af3870d4c` (`master`) + uncommitted M9.0/M9.1 changes (`README.md`, `pyproject.toml`, `src/featureguard/__init__.py`, `m9_developer_adoption_roadmap.md`, `tests/unit/test_packaging.py`).

---

## 1. Repository Audit Findings

### Existing Verified Behavior
- **Packaging (`pyproject.toml`):** Uses `setuptools>=61.0` (`setuptools.build_meta`), `src/` package layout (`[tool.setuptools.packages.find] where = ["src"]`), `requires-python = ">=3.13"`, runtime dependencies (`fastapi>=0.166.0`, `httpcore>=1.0.9`, `httpx>=0.29.0`, `pydantic>=2.14.4,<3.0`, `uvicorn>=0.56.0`), test extras (`httpx2>=2.18.1`, `pytest>=8.0`), and console entry point `featureguard = "featureguard.cli.main:main"`.
- **Verified Working Commands:**
  - Install test/dev dependencies: `python -m pip install -e ".[test]"`
  - Complete test suite: `python -W error::DeprecationWarning -m pytest -v` (configured via `[tool.pytest.ini_options]` with `testpaths = ["tests"]`, `pythonpath = ["src"]`). Currently collects `323` tests (`321 passed`, `2 skipped`, `0 failed`, `0 DeprecationWarning`s, `14 PytestCollectionWarning`s for `TestSequence`/`TestStep` in `src/featureguard/models.py`).
  - Build distributions: `python -m build` (produces `dist/featureguard-0.1.0.tar.gz` and `dist/featureguard-0.1.0-py3-none-any.whl`).
  - Validate metadata: `python -m twine check dist/*`.
  - Fresh wheel smoke test (outside repo): create fresh venv -> `pip install dist/*.whl` -> `python -c "import featureguard; print(featureguard.__version__)"` -> `featureguard --help` -> `featureguard doctor`.
- **Git & `.github/` State:**
  - `.gitignore` already excludes `.venv/`, `__pycache__/`, `*.egg-info/`, `build/`, `dist/`, `.pytest_cache/`, `.env`, `artifacts/`, `outputs/`, `reports/`.
  - `.github/workflows/` does **not** exist yet. (`.github/modernize/.runtime/agent-hooks/` is local agent tooling and must never be committed.)
  - Neither `SECURITY.md` nor `CONTRIBUTING.md` exists yet.
  - Neither `LICENSE` nor license metadata exists (licensing is deliberately deferred).

### Gaps Identified
1. No automated cross-platform CI verifying Ubuntu + Windows on Python `3.13` and `3.14`.
2. No automated `build` + `twine check` + fresh wheel smoke test on pull requests.
3. No Ruff linting/formatting configuration or CI enforcement.
4. No automated dependency vulnerability scanning (`pip-audit`).
5. No `SECURITY.md` or `CONTRIBUTING.md` governance documentation.

---

## 2. Proposed Workflow Architecture

Use **two focused, least-privilege GitHub Actions workflows** instead of a single monolithic file or an over-engineered multi-workflow mesh:

1. **`.github/workflows/ci.yml`** — Core validation pipeline:
   - `test` job: 2×2 matrix (`ubuntu-latest`, `windows-latest` × Python `3.13`, `3.14`) running `pytest -W error::DeprecationWarning`.
   - `package` job (runs on `ubuntu-latest`, Python `3.14`, after or parallel to `test` — recommended **parallel** for fast feedback, or `needs: test` if artifact retention is gated on tests passing): builds sdist + wheel, runs `twine check`, installs the wheel into a fresh isolated venv, and runs import + CLI smoke tests outside the repo directory.
   - `lint` job (optional or integrated with Ruff): runs `ruff check` and `ruff format --check` once Ruff adoption baseline is clean.
2. **`.github/workflows/security.yml`** — Dependency vulnerability & hygiene pipeline:
   - Runs on `pull_request`, `push` to `master`, and weekly `schedule` (`cron`) to catch newly disclosed CVEs between commits.
   - Installs runtime + test dependencies and runs `pip-audit` (reporting JSON/table output).

### Trade-Off: Packaging Validation Separate vs. Inside the Matrix
- **Decision:** Run `package` as a **dedicated single job** (on `ubuntu-latest`, Python `3.14`) rather than 4× inside the OS/Python matrix, while **CLI subprocess acceptance** (`test_cli_acceptance_subprocess.py`) already runs inside the 4× `test` matrix (verifying `featureguard.exe` on Windows and `featureguard` on Linux across both Python `3.13` and `3.14`).
- **Rationale:** `featureguard` builds a pure-Python `py3-none-any` wheel; building and `twine`-checking 4 identical wheels wastes CI minutes without extra coverage, whereas running `test_cli_acceptance_subprocess.py` in the matrix already validates platform-specific console scripts on both Windows and Ubuntu.

---

## 3. Exact Proposed Workflow & Governance Files

| Proposed File | Why Needed |
| :--- | :--- |
| `.github/workflows/ci.yml` | Automates cross-platform (`ubuntu-latest`, `windows-latest`) Python `3.13`/`3.14` test execution with `-W error::DeprecationWarning`, Ruff checks, and `build`/`twine`/wheel smoke testing. |
| `.github/workflows/security.yml` | Automates dependency vulnerability scanning (`pip-audit`) on PRs, `master` pushes, and weekly schedule without coupling CVE feed flakiness to unit test runs. |
| `SECURITY.md` | Establishes private vulnerability reporting instructions, supported versions, scope, and security boundaries (no unapproved email/SLA invented). |
| `CONTRIBUTING.md` | Documents local setup, Python `3.13+` support, `pytest`/`ruff` commands, PR expectations, and M1–M8 security/authority boundaries (without making a license claim). |
| `pyproject.toml` *(proposed addition)* | Adds `[project.optional-dependencies].dev` (or `lint`/`build`) and `[tool.ruff]` configuration. |

---

## 4. CI Matrix and Job Dependencies

```text
[push / pull_request on master]
  ├── test (ubuntu-latest, windows-latest × 3.13, 3.14)
  ├── package (ubuntu-latest × 3.14)  [builds sdist+wheel, twine check, fresh-venv wheel smoke test]
  └── lint (ubuntu-latest × 3.14)     [ruff check + ruff format --check]

[security.yml: push / pull_request / weekly cron]
  └── dependency-audit (ubuntu-latest × 3.14)  [pip-audit]
```

- `fail-fast: false` on the `test` matrix so a Windows-only failure does not cancel Linux diagnostics (and vice versa).
- `test_cli_acceptance_subprocess.py` uses `sys.executable`'s sibling `featureguard` / `featureguard.exe`; running `pip install -e ".[test]"` in `test` ensures the console script is present on both OSes.
- Retain `pytest` JUnit XML or failure logs via `actions/upload-artifact` only `if: failure()` to aid debugging without bloating storage.

---

## 5. Exact Commands for Each Job

### Job 1: `test` (`ubuntu-latest` / `windows-latest`, Python `3.13` / `3.14`)
```powershell
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
python -W error::DeprecationWarning -m pytest -v
```
*(Works identically in `bash` on Ubuntu and `pwsh` on Windows because `[tool.pytest.ini_options]` sets `testpaths = ["tests"]` and `pythonpath = ["src"]`, and `pip install -e ".[test]"` installs `featureguard` / `featureguard.exe` into the active Python `Scripts`/`bin` directory.)*

### Job 2: `package` (`ubuntu-latest`, Python `3.14`)
```bash
python -m pip install --upgrade pip build twine
python -m build
python -m twine check dist/*
python -m venv /tmp/fg_wheel_venv
/tmp/fg_wheel_venv/bin/python -m pip install dist/*.whl
(cd /tmp && /tmp/fg_wheel_venv/bin/python -c "import featureguard; print(featureguard.__version__)")
(cd /tmp && /tmp/fg_wheel_venv/bin/featureguard --help)
(cd /tmp && /tmp/fg_wheel_venv/bin/featureguard doctor)
```
*(Runs completely offline from any Ollama server or candidate application.)*

### Job 3: `lint` (`ubuntu-latest`, Python `3.14`)
```bash
python -m pip install --upgrade pip ruff
ruff check src tests
ruff format --check src tests
```

### Job 4: `dependency-audit` (`security.yml`, `ubuntu-latest`, Python `3.14`)
```bash
python -m pip install --upgrade pip pip-audit
python -m pip install -e ".[test]"
python -m pip_audit
```

---

## 6. Ruff Adoption Recommendation

- **Proposed Config in `pyproject.toml`:**
  - `[tool.ruff]` with `target-version = "py313"`, `line-length = 100`.
  - `[tool.ruff.lint]` starting with conservative, high-signal rules: `["E", "F", "I", "UP", "B"]` (pycodestyle errors, pyflakes, isort, pyupgrade, bugbear), ignoring `E501` initially if existing docstrings/prompts exceed 100 chars.
- **Gradual Adoption Strategy:**
  1. Run `ruff check src tests` and `ruff format --check src tests` locally first to measure existing violation count.
  2. Do **not** auto-reformat the entire M1–M8 codebase in one noisy diff. Instead, enable `ruff check` on critical correctness rules (`F`, `E9`, `B`) first, or configure `ruff` formatting checks for newly modified files (`git diff`) before enforcing repo-wide formatting.

---

## 7. Dependency Security Automation Recommendation

- **Tool:** `pip-audit` (lightweight, PyPA-maintained, checks installed environment against PyPI/OSV advisories; no external SaaS account or heavyweight SBOM server needed).
- **Scope:** Scans both runtime (`fastapi`, `httpcore`, `httpx`, `pydantic`, `uvicorn` + transitive deps) and test (`httpx2`, `pytest`) dependencies.
- **PR Blocking Policy (Unresolved Decision):**
  - *Recommended:* Run `pip-audit` as a **non-blocking warning (`continue-on-error: true`) on PRs** initially (or block only when a fix version exists), while keeping weekly scheduled runs strict so upstream zero-fix advisories don't freeze unrelated PRs.
- **Honest Limitation:** A clean `pip-audit` run only checks known CVEs in installed packages; it does **not** prove application logic, prompt injection defenses, or local Ollama security are bug-free.

---

## 8. `SECURITY.md` Outline

1. **Supported Versions:** State that `0.1.x` (`master`) receives security fixes; older snapshots are unsupported.
2. **Reporting a Vulnerability:** Direct reporters to GitHub Security Advisories (`https://github.com/SuryaDev-code/FeatureGuard/security/advisories/new`) for private reporting rather than public GitHub issues. *(Do not invent an unapproved email address.)*
3. **What to Include:** Affected module/CLI command, reproduction steps, expected vs. actual security boundary behavior, and impact assessment.
4. **Response Process:** Best-effort maintainer triage and coordinated disclosure timeline *(do not promise unapproved SLA hours/days)*.
5. **Security Scope & Known Limitations:** Summarize FeatureGuard's trust boundaries (no candidate code execution, local-only Ollama `127.0.0.1`/`::1`, `{{var}}` secret placeholders, `reviewer_id` as audit metadata not authentication, `SourceSpan` offset grounding vs. semantic entailment).

---

## 9. `CONTRIBUTING.md` Outline

1. **Prerequisites & Setup:** Python `>=3.13`, creating a venv, `pip install -e ".[test]"`.
2. **Running Tests:** `python -W error::DeprecationWarning -m pytest -v` (explain the 2 expected skips when live Ollama is absent).
3. **Code Quality & Style:** Ruff lint/format expectations and keeping M1–M7 authority/independence boundaries intact.
4. **Pull Request Expectations:** Small focused PRs, unit + integration tests for behavior changes, no new runtime dependencies without justification, no plaintext secrets or `.env` files, and no license/copyright header assumptions while licensing is deferred.
5. **Issue Reporting:** Clear reproduction steps, OS, Python version, and `featureguard doctor --json` output (redacted).

---

## 10. Workflow Security Considerations

- **Least-Privilege `GITHUB_TOKEN`:** Set top-level `permissions: contents: read` on `ci.yml` and `security.yml`.
- **Immutable Action Pinning:** Pin `actions/checkout`, `actions/setup-python`, and `actions/upload-artifact` to full 40-character commit SHAs with version comments (e.g., `# v4.x.x`).
- **No Secrets / No Privileged Triggers:** Never use `pull_request_target`; never pass repository secrets into PR jobs; all tests use deterministic fakes and loopback HTTP servers.
- **No Publishing / No Releases:** Explicitly exclude `pypa/gh-action-pypi-publish`, `twine upload`, tag triggers, or auto-release jobs.
- **Safe Artifacts:** Upload only test failure logs/reports (`if: failure()`, short retention e.g. `7` days) — never upload `.env` or credential fixtures.

---

## 11. Staged Implementation Sequence

1. **Step 1 (Governance Docs):** Create `SECURITY.md` and `CONTRIBUTING.md` (requires owner confirmation of security reporting channel).
2. **Step 2 (CI Core Workflow):** Create `.github/workflows/ci.yml` with `test` (2×2 matrix) and `package` jobs, verify on a PR/branch.
3. **Step 3 (Ruff Baseline & Config):** Run `ruff check` locally to assess existing code, add `[tool.ruff]` to `pyproject.toml`, and add `lint` job to `ci.yml`.
4. **Step 4 (Dependency Audit):** Create `.github/workflows/security.yml` running `pip-audit` on PRs and weekly schedule.

---

## 12. Risks, Compatibility Concerns & Acceptance Criteria

- **Windows vs. Linux Path/Line-Ending Differences:** Git CRLF warnings observed on Windows; tests must use `pathlib.Path` and `tempfile.TemporaryDirectory()` (already followed in M8 tests). `featureguard` console script is `.exe` on Windows and extensionless on Linux (`test_cli_acceptance_subprocess.py` already handles `os.name == "nt"`).
- **Python 3.13 vs. 3.14:** `pyproject.toml` requires `>=3.13`; running CI on both 3.13 and 3.14 catches version-specific `DeprecationWarning`s or stdlib differences early.
- **Acceptance Criteria for M9.2 Implementation:**
  - All 4 matrix legs (`ubuntu-latest`/`windows-latest` × `3.13`/`3.14`) pass `pytest -W error::DeprecationWarning`.
  - `package` job passes `build`, `twine check`, and non-editable wheel smoke test (`__version__`, `--help`, `doctor`).
  - `security.yml` completes `pip-audit` cleanly with `contents: read` permissions.
  - `SECURITY.md` and `CONTRIBUTING.md` exist with no invented emails, SLAs, or licensing claims.
