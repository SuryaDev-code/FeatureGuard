"""Requirement Intelligence application service (M8.2)."""

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from featureguard.llm.base import LLMError, LLMProvider
from featureguard.project import (
    ArtifactCategory,
    ArtifactInfo,
    ProjectError,
    ProjectNotFoundError,
    artifact_exists,
    list_artifacts,
    load_artifact,
    open_project,
    save_artifact,
    write_atomic_json_value,
)
from featureguard.requirements import (
    ClarificationError,
    ClarificationInput,
    ExpectedBehaviourSpec,
    GroundingValidationError,
    RequirementAnalysisLimits,
    RequirementExtractionError,
    RequirementStatus,
    apply_clarifications as _apply_clarifications,
    analyze_requirements_with_metadata,
    compute_text_hashes,
    validate_spec,
    validate_spec_structure,
)
from featureguard.services.errors import (
    ServiceExecutionError,
    ServiceNotFoundError,
    ServiceValidationError,
)
from featureguard.services.models import (
    DOMAIN_SERIALIZATION_VERSION,
    RequirementAnalysisServiceResult,
)
from featureguard.services.serialization import (
    deserialize_spec,
    serialize_spec,
)


def _source_artifact_name(spec_name: str) -> str:
    return f"{spec_name}_source"


class RequirementReviewService:
    """Application service for requirement analysis, persistence, and clarification."""

    def analyze_requirements(
        self,
        project_root: str | Path,
        original_text: str,
        provider: LLMProvider,
        *,
        spec_name: str = "spec",
        spec_id: str | None = None,
        limits: RequirementAnalysisLimits | None = None,
        temperature: float = 0.0,
        timeout_s: float | None = None,
        overwrite: bool = False,
    ) -> RequirementAnalysisServiceResult:
        """Analyze natural-language requirements and persist validated spec + source."""
        if not isinstance(original_text, str) or not original_text.strip():
            raise ServiceValidationError("original_text must be a non-empty string.")
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        try:
            analysis = analyze_requirements_with_metadata(
                original_text,
                provider,
                spec_id=spec_id,
                limits=limits,
                temperature=temperature,
            )
        except (RequirementExtractionError, GroundingValidationError, ValueError) as exc:
            raise ServiceValidationError(f"Requirement analysis failed: {exc}") from exc
        except LLMError as exc:
            raise ServiceExecutionError(f"LLM provider error during requirement analysis: {exc}") from exc

        _, orig_hash, norm_hash = compute_text_hashes(original_text)
        source_payload = {
            "original_text": original_text,
            "original_text_sha256": orig_hash,
            "normalized_text_sha256": norm_hash,
        }
        try:
            save_artifact(
                handle.root_path,
                ArtifactCategory.REQUIREMENTS,
                _source_artifact_name(spec_name),
                source_payload,
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
            save_artifact(
                handle.root_path,
                ArtifactCategory.REQUIREMENTS,
                spec_name,
                serialize_spec(analysis.spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return self._build_service_result(spec_name, analysis.spec, analysis.metadata)

    def save_spec(
        self,
        project_root: str | Path,
        spec: ExpectedBehaviourSpec,
        *,
        spec_name: str = "spec",
        original_text: str | None = None,
        overwrite: bool = False,
    ) -> Path:
        """Validate and persist an ExpectedBehaviourSpec artifact."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        try:
            if original_text is not None:
                validate_spec(spec, original_text)
            else:
                validate_spec_structure(spec)
        except GroundingValidationError as exc:
            raise ServiceValidationError(str(exc)) from exc

        try:
            if original_text is not None:
                _, orig_hash, norm_hash = compute_text_hashes(original_text)
                save_artifact(
                    handle.root_path,
                    ArtifactCategory.REQUIREMENTS,
                    _source_artifact_name(spec_name),
                    {
                        "original_text": original_text,
                        "original_text_sha256": orig_hash,
                        "normalized_text_sha256": norm_hash,
                    },
                    schema_version=DOMAIN_SERIALIZATION_VERSION,
                    overwrite=overwrite,
                )
            return save_artifact(
                handle.root_path,
                ArtifactCategory.REQUIREMENTS,
                spec_name,
                serialize_spec(spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def load_spec(
        self,
        project_root: str | Path,
        spec_name: str = "spec",
        *,
        original_text: str | None = None,
    ) -> ExpectedBehaviourSpec:
        """Load and deterministically revalidate an ExpectedBehaviourSpec artifact."""
        try:
            handle = open_project(project_root)
            if not artifact_exists(handle.root_path, ArtifactCategory.REQUIREMENTS, spec_name):
                raise ServiceNotFoundError(f"Spec {spec_name!r} not found in project.")
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.REQUIREMENTS,
                spec_name,
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        spec = deserialize_spec(payload)

        resolved_text = original_text
        if resolved_text is None and artifact_exists(
            handle.root_path, ArtifactCategory.REQUIREMENTS, _source_artifact_name(spec_name)
        ):
            source_payload = load_artifact(
                handle.root_path,
                ArtifactCategory.REQUIREMENTS,
                _source_artifact_name(spec_name),
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            raw_text = source_payload.get("original_text")
            if isinstance(raw_text, str):
                resolved_text = raw_text

        try:
            if resolved_text is not None:
                validate_spec(spec, resolved_text)
            else:
                validate_spec_structure(spec)
        except GroundingValidationError as exc:
            raise ServiceValidationError(f"Persisted spec failed validation: {exc}") from exc

        return spec

    def list_specs(self, project_root: str | Path) -> tuple[ArtifactInfo, ...]:
        """List requirement artifacts stored in the project."""
        try:
            handle = open_project(project_root)
            return list_artifacts(handle.root_path, ArtifactCategory.REQUIREMENTS)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def list_open_ambiguities(
        self,
        project_root: str | Path,
        *,
        spec_name: str = "spec",
    ) -> tuple[dict[str, Any], ...]:
        """Return open ambiguity flags for a persisted ExpectedBehaviourSpec."""
        spec = self.load_spec(project_root, spec_name)
        items: list[dict[str, Any]] = []
        for req in spec.requirements:
            for flag in req.ambiguities:
                items.append(
                    {
                        "requirement_id": req.requirement_id,
                        "status": req.status.value,
                        "code": flag.code,
                        "message": flag.message,
                        "question_for_user": flag.question_for_user,
                    }
                )
        return tuple(items)

    def apply_clarifications(
        self,
        project_root: str | Path,
        clarifications: Sequence[ClarificationInput],
        *,
        spec_name: str = "spec",
        output_spec_name: str | None = None,
        original_text: str | None = None,
        overwrite: bool = False,
    ) -> RequirementAnalysisServiceResult:
        """Apply user clarifications to a persisted spec and save the updated version."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        spec = self.load_spec(handle.root_path, spec_name, original_text=original_text)

        resolved_text = original_text
        if resolved_text is None and artifact_exists(
            handle.root_path, ArtifactCategory.REQUIREMENTS, _source_artifact_name(spec_name)
        ):
            source_payload = load_artifact(
                handle.root_path,
                ArtifactCategory.REQUIREMENTS,
                _source_artifact_name(spec_name),
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            raw_text = source_payload.get("original_text")
            if isinstance(raw_text, str):
                resolved_text = raw_text

        try:
            updated_spec = _apply_clarifications(
                spec,
                clarifications,
                original_text=resolved_text,
            )
        except (ClarificationError, GroundingValidationError, ValueError) as exc:
            raise ServiceValidationError(f"Clarification failed: {exc}") from exc

        target_name = output_spec_name or spec_name
        try:
            if resolved_text is not None and target_name != spec_name:
                if not artifact_exists(
                    handle.root_path,
                    ArtifactCategory.REQUIREMENTS,
                    _source_artifact_name(target_name),
                ):
                    _, orig_hash, norm_hash = compute_text_hashes(resolved_text)
                    save_artifact(
                        handle.root_path,
                        ArtifactCategory.REQUIREMENTS,
                        _source_artifact_name(target_name),
                        {
                            "original_text": resolved_text,
                            "original_text_sha256": orig_hash,
                            "normalized_text_sha256": norm_hash,
                        },
                        schema_version=DOMAIN_SERIALIZATION_VERSION,
                        overwrite=overwrite,
                    )
            save_artifact(
                handle.root_path,
                ArtifactCategory.REQUIREMENTS,
                target_name,
                serialize_spec(updated_spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return self._build_service_result(target_name, updated_spec, None)

    def export_clarification_template(
        self,
        project_root: str | Path,
        output_path: str | Path,
        *,
        spec_name: str = "spec",
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Export a pending clarification answer template without fabricating answers."""
        if not str(output_path).strip():
            raise ServiceValidationError("Template output path cannot be empty.")
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        ambiguities = self.list_open_ambiguities(handle.root_path, spec_name=spec_name)
        if not ambiguities:
            return {
                "exported": False,
                "spec_name": spec_name,
                "ambiguity_count": 0,
                "output_path": None,
            }

        items = [
            {
                "clarification_id": f"CLR-{idx:03d}",
                "requirement_id": amb["requirement_id"],
                "question": amb["question_for_user"],
                "answer": "",
                "target_field": "expected_outcomes",
                "resolved": False,
            }
            for idx, amb in enumerate(ambiguities, start=1)
        ]

        target = Path(output_path)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            write_atomic_json_value(target, items, overwrite=overwrite)
        except (OSError, ProjectError) as exc:
            raise ServiceValidationError(str(exc)) from exc

        return {
            "exported": True,
            "spec_name": spec_name,
            "ambiguity_count": len(items),
            "output_path": str(target),
        }

    def apply_clarification_dicts(
        self,
        project_root: str | Path,
        items: Sequence[Mapping[str, Any]],
        *,
        spec_name: str = "spec",
        output_spec_name: str | None = None,
        original_text: str | None = None,
        overwrite: bool = False,
    ) -> RequirementAnalysisServiceResult:
        """Parse mapping payloads into ClarificationInput and apply clarifications."""
        if not items:
            raise ServiceValidationError("At least one clarification item must be provided.")
        parsed: list[ClarificationInput] = []
        for idx, raw in enumerate(items):
            if not isinstance(raw, Mapping):
                raise ServiceValidationError(f"Clarification item [{idx}] must be an object.")
            try:
                parsed.append(
                    ClarificationInput(
                        clarification_id=str(raw["clarification_id"]),
                        requirement_id=str(raw["requirement_id"]),
                        question=str(raw["question"]),
                        answer=str(raw["answer"]),
                        target_field=str(raw.get("target_field", "expected_outcomes")),
                        target_claim_index=raw.get("target_claim_index"),
                        resolved=bool(raw.get("resolved", True)),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise ServiceValidationError(
                    f"Invalid clarification item [{idx}]: {exc}"
                ) from exc

        return self.apply_clarifications(
            project_root,
            parsed,
            spec_name=spec_name,
            output_spec_name=output_spec_name,
            original_text=original_text,
            overwrite=overwrite,
        )

    @staticmethod
    def _build_service_result(
        spec_name: str,
        spec: ExpectedBehaviourSpec,
        metadata: Any,
    ) -> RequirementAnalysisServiceResult:
        unresolved = tuple(
            req.requirement_id
            for req in spec.requirements
            if req.status != RequirementStatus.CLEAR or bool(req.ambiguities)
        )
        clarification_needed = bool(unresolved) or bool(spec.clarification_questions)
        return RequirementAnalysisServiceResult(
            spec_name=spec_name,
            spec=spec,
            metadata=metadata,
            clarification_needed=clarification_needed,
            unresolved_requirement_ids=unresolved,
        )
