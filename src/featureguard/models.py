"""Minimum shared domain contracts for FeatureGuard."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


class RunStatus(StrEnum):
    """Lifecycle status of a verification run."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class VerificationRun:
    """Represents a single verification run against a target REST application."""

    run_id: str
    target_base_url: str
    status: RunStatus = RunStatus.PENDING
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    error: str | None = None


@dataclass
class TestStep:
    """A single deterministic HTTP step within a test sequence."""

    __test__ = False

    step_id: str
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    extract_vars: dict[str, str] = field(default_factory=dict)
    expected_status: int = 200


@dataclass
class TestSequence:
    """An ordered sequence of deterministic HTTP test steps."""

    __test__ = False

    sequence_id: str
    name: str
    steps: list[TestStep] = field(default_factory=list)


@dataclass
class StepObservation:
    """Factual runtime observation recorded from executing a single TestStep."""

    step_id: str
    request_summary: str
    status_code: int | None = None
    response_body: Any = None
    latency_ms: float = 0.0
    extracted_vars: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    status_matched: bool | None = None
    response_headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ExecutionTrace:
    """Ordered runtime observations produced by executing a TestSequence."""

    sequence_id: str
    observations: list[StepObservation] = field(default_factory=list)
    aborted: bool = False
    abort_reason: str | None = None
