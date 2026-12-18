"""Read-only, state-aware next-step guidance contracts for the FeatureGuard CLI (M9.3C.3)."""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class GuidanceStep:
    """Single informational, attention, or blocked next-step recommendation."""

    message: str
    command: str | None = None
    reason: str | None = None
    priority: str = "info"  # "info" | "attention" | "blocked"

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "priority": self.priority,
            "message": self.message,
        }
        if self.command:
            payload["command"] = self.command
        if self.reason:
            payload["reason"] = self.reason
        return payload


def serialize_guidance(steps: Sequence[GuidanceStep]) -> list[dict[str, Any]]:
    """Convert guidance steps to JSON-serializable dictionaries."""
    return [step.to_dict() for step in steps]
