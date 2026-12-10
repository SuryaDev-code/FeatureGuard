"""Application-level configuration management for FeatureGuard."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
import os


ENV_PREFIX = "FEATUREGUARD_"


class Environment(StrEnum):
    """Supported application runtime environments."""

    DEVELOPMENT = "development"
    TESTING = "testing"
    PRODUCTION = "production"


class LogLevel(StrEnum):
    """Supported application logging levels."""

    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


def _parse_environment(value: Environment | str) -> Environment:
    if isinstance(value, Environment):
        return value
    if not isinstance(value, str):
        raise ValueError(
            f"Invalid environment {value!r}: expected one of "
            f"{', '.join(e.value for e in Environment)}."
        )
    normalized = value.strip().lower()
    try:
        return Environment(normalized)
    except ValueError as exc:
        raise ValueError(
            f"Invalid environment {value!r}: expected one of "
            f"{', '.join(e.value for e in Environment)}."
        ) from exc


def _parse_log_level(value: LogLevel | str) -> LogLevel:
    if isinstance(value, LogLevel):
        return value
    if not isinstance(value, str):
        raise ValueError(
            f"Invalid log_level {value!r}: expected one of "
            f"{', '.join(level.value for level in LogLevel)}."
        )
    normalized = value.strip().upper()
    try:
        return LogLevel(normalized)
    except ValueError as exc:
        raise ValueError(
            f"Invalid log_level {value!r}: expected one of "
            f"{', '.join(level.value for level in LogLevel)}."
        ) from exc


@dataclass(frozen=True)
class Settings:
    """Immutable application-level settings for FeatureGuard."""

    app_name: str = "FeatureGuard"
    environment: Environment = Environment.DEVELOPMENT
    log_level: LogLevel = LogLevel.INFO

    def __post_init__(self) -> None:
        if not isinstance(self.app_name, str) or not self.app_name.strip():
            raise ValueError("Invalid app_name: must be a non-empty string.")
        object.__setattr__(self, "app_name", self.app_name.strip())
        object.__setattr__(self, "environment", _parse_environment(self.environment))
        object.__setattr__(self, "log_level", _parse_log_level(self.log_level))

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        """Load and validate Settings from environment variables."""
        source = os.environ if env is None else env

        kwargs: dict[str, object] = {}
        app_name_key = f"{ENV_PREFIX}APP_NAME"
        if app_name_key in source:
            kwargs["app_name"] = source[app_name_key]

        env_key = f"{ENV_PREFIX}ENVIRONMENT"
        if env_key in source:
            kwargs["environment"] = source[env_key]

        log_level_key = f"{ENV_PREFIX}LOG_LEVEL"
        if log_level_key in source:
            kwargs["log_level"] = source[log_level_key]

        return cls(**kwargs)  # type: ignore[arg-type]
