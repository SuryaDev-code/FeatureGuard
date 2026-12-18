"""FeatureGuard package."""

from importlib.metadata import PackageNotFoundError, version as _pkg_version

from featureguard.orchestrator import (
    CodeIntelSummary,
    CompilationSummary,
    ExecutionSummary,
    OrchestrationDiagnostic,
    OrchestrationLimits,
    OrchestrationRequest,
    OrchestrationResult,
    StageStatus,
    StageSummary,
    StateFlowSummary,
    WorkflowStatus,
    run_verification_workflow,
)

__all__ = [
    "CodeIntelSummary",
    "CompilationSummary",
    "ExecutionSummary",
    "OrchestrationDiagnostic",
    "OrchestrationLimits",
    "OrchestrationRequest",
    "OrchestrationResult",
    "StageStatus",
    "StageSummary",
    "StateFlowSummary",
    "WorkflowStatus",
    "__version__",
    "run_verification_workflow",
]


def _resolve_version() -> str:
    try:
        return _pkg_version("featureguard")
    except PackageNotFoundError:
        return "0.2.0rc1"


__version__: str = _resolve_version()
