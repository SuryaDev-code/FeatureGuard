"""CLI exit codes and secret-safe exception types (M8.3)."""

from enum import IntEnum


class ExitCode(IntEnum):
    """Deterministic CLI process exit codes."""

    OK = 0
    GENERAL_FAILURE = 1
    INVALID_USAGE = 2
    PROJECT_INVALID = 3
    PROVIDER_OR_EXECUTION_ERROR = 4


class CLIError(Exception):
    """Expected user or workspace error handled cleanly by the CLI entry point."""

    def __init__(
        self,
        message: str,
        exit_code: ExitCode = ExitCode.GENERAL_FAILURE,
        *,
        hint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code
        self.hint = hint.strip() if isinstance(hint, str) and hint.strip() else None
