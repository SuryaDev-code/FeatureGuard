"""Typed, secret-safe exceptions for the FeatureGuard Application Service Layer (M8.2)."""


class ServiceError(ValueError):
    """Base exception for FeatureGuard application service failures."""


class ServiceValidationError(ServiceError):
    """Raised when service inputs or revalidated domain artifacts fail validation."""


class ServiceSerializationError(ServiceError):
    """Raised when domain artifact serialization or strict deserialization fails."""


class ServiceNotFoundError(ServiceError):
    """Raised when a requested persisted project artifact cannot be found."""


class ServiceExecutionError(ServiceError):
    """Raised when provider or workflow execution fails at the service boundary."""


class ServiceApprovalError(ServiceError):
    """Raised when candidate approval creation or verification fails."""
