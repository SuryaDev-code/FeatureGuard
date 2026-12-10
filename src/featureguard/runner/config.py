"""Execution limits configuration for the deterministic HTTP runner."""

from dataclasses import dataclass
import math


def _validate_positive_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"Invalid {name} {value!r}: must be a positive integer.")


def _validate_positive_float(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Invalid {name} {value!r}: must be a positive number.")
    numeric = float(value)
    if math.isnan(numeric) or math.isinf(numeric) or numeric <= 0.0:
        raise ValueError(f"Invalid {name} {value!r}: must be a finite positive number.")
    return numeric


@dataclass(frozen=True)
class RunnerLimits:
    """Conservative execution limits for deterministic HTTP sequence runs."""

    max_steps_per_sequence: int = 50
    request_timeout_s: float = 10.0
    total_timeout_s: float = 60.0
    max_response_bytes: int = 1_048_576
    max_response_header_bytes: int = 16_384

    def __post_init__(self) -> None:
        _validate_positive_int("max_steps_per_sequence", self.max_steps_per_sequence)
        req_timeout = _validate_positive_float("request_timeout_s", self.request_timeout_s)
        total_timeout = _validate_positive_float("total_timeout_s", self.total_timeout_s)
        if total_timeout < req_timeout:
            raise ValueError(
                f"Invalid total_timeout_s ({total_timeout}): "
                f"must be greater than or equal to request_timeout_s ({req_timeout})."
            )
        _validate_positive_int("max_response_bytes", self.max_response_bytes)
        _validate_positive_int("max_response_header_bytes", self.max_response_header_bytes)

        object.__setattr__(self, "request_timeout_s", req_timeout)
        object.__setattr__(self, "total_timeout_s", total_timeout)
