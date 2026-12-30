"""Independent Oracle domain contracts and mapping validator."""

from featureguard.oracle.evaluator import evaluate_spec
from featureguard.oracle.models import (
    AssertionKind,
    AssertionResult,
    AttestedCondition,
    EvaluationContext,
    EvidenceCitation,
    GlobalInvariantBinding,
    ImplementationStatus,
    InvariantVerificationResult,
    OracleAssertion,
    OracleMapping,
    OracleVerdictKind,
    RequirementBinding,
    RequirementVerificationResult,
    SequenceStepScope,
    VerificationReport,
)
from featureguard.oracle.validator import (
    OracleMappingValidationError,
    validate_oracle_mapping,
)

__all__ = [
    "AssertionKind",
    "AssertionResult",
    "AttestedCondition",
    "EvaluationContext",
    "EvidenceCitation",
    "GlobalInvariantBinding",
    "ImplementationStatus",
    "InvariantVerificationResult",
    "OracleAssertion",
    "OracleMapping",
    "OracleMappingValidationError",
    "OracleVerdictKind",
    "RequirementBinding",
    "RequirementVerificationResult",
    "SequenceStepScope",
    "VerificationReport",
    "evaluate_spec",
    "validate_oracle_mapping",
]
