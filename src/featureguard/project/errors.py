"""Typed, secret-safe exceptions for FeatureGuard project management (M8.1)."""


class ProjectError(ValueError):
    """Base exception for FeatureGuard project workspace and persistence failures."""


class ProjectAlreadyExistsError(ProjectError):
    """Raised when creating a project in a directory that already contains one."""


class ProjectNotFoundError(ProjectError):
    """Raised when a project root or manifest cannot be found."""


class ProjectConfigError(ProjectError):
    """Raised when global or project configuration is malformed or invalid."""


class ProjectValidationError(ProjectError):
    """Raised when project structural or schema validation fails."""


class ProjectStorageError(ProjectError):
    """Raised when JSON artifact persistence or loading fails."""


class ProjectPathSecurityError(ProjectStorageError):
    """Raised when a path, symlink, or artifact name violates containment rules."""
