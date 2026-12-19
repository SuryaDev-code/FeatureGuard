"""Unit tests for M11.2 DiagnosticLimits configuration."""

from __future__ import annotations

import pytest

from featureguard.diagnostics import DiagnosticLimits


class TestDiagnosticLimits:
    def test_defaults_match_m11_1_architecture(self) -> None:
        limits = DiagnosticLimits()
        assert limits.max_failure_cases == 100
        assert limits.max_candidates_per_req == 16
        assert limits.max_workflow_steps == 20
        assert limits.max_localization_depth == 2
        assert limits.max_assertions_per_case == 128
        assert limits.max_diagnostics == 500
        assert limits.max_citation_chars == 300

    def test_immutable(self) -> None:
        limits = DiagnosticLimits()
        with pytest.raises(AttributeError):
            limits.max_failure_cases = 50  # type: ignore[misc]

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"max_failure_cases": 0},
            {"max_failure_cases": -1},
            {"max_failure_cases": True},
            {"max_failure_cases": 100_000},
            {"max_candidates_per_req": 0},
            {"max_workflow_steps": 1_000},
            {"max_localization_depth": 0},
            {"max_assertions_per_case": -5},
            {"max_diagnostics": 0},
            {"max_citation_chars": 10_000},
        ],
    )
    def test_invalid_limits_rejected(self, kwargs: dict[str, object]) -> None:
        with pytest.raises(ValueError):
            DiagnosticLimits(**kwargs)  # type: ignore[arg-type]
