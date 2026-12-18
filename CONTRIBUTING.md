# Contributing to FeatureGuard

Thank you for your interest in contributing to FeatureGuard.

## Supported Python Versions

- Python `>=3.13` (tested on Python `3.13` and `3.14`).

## Development Environment Setup

Create an isolated virtual environment and install FeatureGuard in editable mode with development (testing and linting) dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

On Linux/macOS:

```bash
python -m venv .venv
./.venv/bin/python -m pip install -e ".[dev]"
```

(Use `.[test]` if you only need test dependencies without Ruff.)

## Running Tests

Run the complete unit and integration test suites with `DeprecationWarning` treated as an error:

```powershell
.\.venv\Scripts\python.exe -W error::DeprecationWarning -m pytest -v
```

Two tests that require optional live environment conditions (such as a live local Ollama server) are skipped when unavailable.

## Code Quality Checks

FeatureGuard uses Ruff with an initial critical rule set (`E4`, `E7`, `E9`, `F`, `B`) configured in `pyproject.toml`:

```powershell
python -m ruff check src tests
```

Do not reformat unrelated existing files in feature or bug-fix pull requests.

## Pull Request Expectations

- Keep changes focused and scoped to the task.
- Include unit and/or integration tests for behavioral changes.
- Preserve FeatureGuard's authority and independence boundaries (M3 requirements as expected-behaviour source, M4 independent verification oracle, explicit human approval for AI-enriched models, and zero direct engine imports in `cli/`).
- Do not introduce unnecessary runtime dependencies.
- Do not commit virtual environments, caches, `.env` files, or plaintext credentials.

## Issue Reporting

When reporting bugs, please include:

- Operating system and Python version.
- Steps to reproduce.
- Redacted `featureguard doctor --json` output (ensure no secrets are included).

## Security Expectations

Do not report suspected security vulnerabilities in public issues. See [SECURITY.md](SECURITY.md) for private reporting guidance.
