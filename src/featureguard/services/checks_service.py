"""Human-filled stateless HTTP check form service (M24.1).

Reuses M22 mapping validation helpers, atomic JSON writes, and existing
StateFlow / ModelReviewService functions. Zero LLM calls, zero HTTP execution,
zero auto-approval, and fail-closed on every validation error.
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from featureguard.contracts.binding_bridge import (
    _check_stray_braces,
    _freeze_str_map,
    _has_control_chars,
    _SENSITIVE_HEADER_KEYS,
    _validate_headers,
    _validate_query_params,
)
from featureguard.contracts.import_bundle import FORBIDDEN_SECRET_KEYS
from featureguard.project.storage import validate_safe_relative_name
from featureguard.project import (
    ArtifactCategory,
    ProjectError,
    ProjectNotFoundError,
    artifact_exists,
    open_project,
    save_artifact,
    write_atomic_json_file,
)
from featureguard.requirements.models import (
    ExpectedBehaviourSpec,
    ProvenanceKind,
    RequirementStatus,
)
from featureguard.services.binding_bridge_service import (
    _ENV_MUSTACHE_RE,
    _SINGLE_BRACE_RE,
    _VALID_MUSTACHE_RE,
    BindingBridgeService,
    _read_strict_json,
)
from featureguard.services.errors import (
    ServiceNotFoundError,
    ServiceValidationError,
)
from featureguard.services.model_service import ModelReviewService
from featureguard.services.requirement_service import RequirementReviewService
from featureguard.services.serialization import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_action_bindings,
    serialize_enrichment_result,
)
from featureguard.stateflow.canonical import (
    canonical_state_model_sha256,
    compute_bound_request_sha256,
)
from featureguard.stateflow.enrichment import (
    CandidateLifecycleState,
    ElementSupportAssessment,
    ProposalOrigin,
    SemanticSupportStatus,
    StateModelEnrichmentResult,
    compute_approval_fingerprint,
    compute_limits_fingerprint,
    compute_support_assessments_sha256,
    reconcile_element_assessments,
)
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    ConstraintAttestation,
    ExpectedStatusSpec,
    StateModel,
    StateTransition,
)
from featureguard.stateflow.validator import validate_state_model

CHECKS_TEMPLATE_SCHEMA_VERSION = "1.0"
_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})
_HTTP_STATUS_RE = re.compile(r"\b([1-5][0-9]{2})\b")
_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_PLACEHOLDER_TOKEN_RE = re.compile(r"\{\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}\}")
_ENV_REF_VALUE_RE = re.compile(r"env:[A-Za-z_][A-Za-z0-9_]*")
_VAR_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "spec_name",
        "spec_id",
        "original_text_sha256",
        "normalized_text_sha256",
        "checks",
    }
)
_CHECK_ENTRY_KEYS = frozenset(
    {
        "requirement_id",
        "requirement_text",
        "checkable",
        "not_checkable_reason",
        "authoritative_outcome_claims",
        "suggested_status",
        "decision",
        "outcome_claim_ref",
        "method",
        "path",
        "query",
        "headers",
        "body",
        "env_refs",
        "expected_status",
    }
)
_OPTIONAL_CHECK_ENTRY_KEYS = frozenset({"conditions"})
_CONDITION_ENTRY_KEYS = frozenset({"claim_ref", "text", "provenance", "clarification_id", "attested", "rationale"})
_ATTESTABLE_REF_RE = re.compile(r"^(preconditions|constraints)\[(0|[1-9][0-9]*)\]$")


def _suggest_status(texts: list[str]) -> int | None:
    found: set[int] = set()
    for text in texts:
        for m in _HTTP_STATUS_RE.findall(text):
            code = int(m)
            if 100 <= code <= 599:
                found.add(code)
    if len(found) == 1:
        return next(iter(found))
    return None


def _validate_path(req_id: str, raw_path: object) -> str:
    if not isinstance(raw_path, str) or not raw_path:
        raise ServiceValidationError(f"{req_id}: path must be a non-empty string starting with '/'.")
    if not raw_path.startswith("/"):
        raise ServiceValidationError(f"{req_id}: path must start with '/'.")
    if _has_control_chars(raw_path) or any(ch.isspace() for ch in raw_path):
        raise ServiceValidationError(f"{req_id}: path must not contain whitespace or control characters.")
    if "://" in raw_path or raw_path.startswith("//"):
        raise ServiceValidationError(f"{req_id}: path must be a relative path without scheme or host.")
    if "?" in raw_path or "#" in raw_path:
        raise ServiceValidationError(f"{req_id}: path must not include query string or fragment; use 'query'.")
    if ".." in raw_path.split("/"):
        raise ServiceValidationError(f"{req_id}: path must not contain '..' traversal segments.")
    scrubbed = _VALID_MUSTACHE_RE.sub("var", raw_path)
    if _SINGLE_BRACE_RE.search(scrubbed) or "{" in scrubbed or "}" in scrubbed:
        raise ServiceValidationError(f"{req_id}: path contains invalid brace or placeholder syntax.")
    return raw_path


def _reject_body_secrets(req_id: str, obj: Any, *, prefix: str = "body") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            if key_str.lower() in FORBIDDEN_SECRET_KEYS:
                if v is None or v == "":
                    continue
                if isinstance(v, str) and _PLACEHOLDER_TOKEN_RE.fullmatch(v.strip()) is not None:
                    continue
                raise ServiceValidationError(
                    f"{req_id}: sensitive body field {prefix}.{key_str!r} must use a "
                    "'{{var}}' placeholder; plaintext secret values are forbidden."
                )
            _reject_body_secrets(req_id, v, prefix=f"{prefix}.{key_str}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _reject_body_secrets(req_id, item, prefix=f"{prefix}[{idx}]")


def _validate_env_refs(req_id: str, raw_env_refs: object) -> dict[str, str]:
    if not isinstance(raw_env_refs, dict):
        raise ServiceValidationError(f"{req_id}: env_refs must be a JSON object.")
    out: dict[str, str] = {}
    for k, v in raw_env_refs.items():
        if not isinstance(k, str) or _VAR_NAME_RE.fullmatch(k) is None:
            raise ServiceValidationError(f"{req_id}: invalid env_refs key {k!r}.")
        if not isinstance(v, str) or _ENV_REF_VALUE_RE.fullmatch(v) is None:
            raise ServiceValidationError(
                f"{req_id}: env_refs[{k!r}] must match 'env:VAR_NAME'."
            )
        out[k] = v
    return out


class StatelessChecksService:
    """Service backing ``featureguard checks template`` and ``featureguard checks build``."""

    def __init__(
        self,
        *,
        req_service: RequirementReviewService | None = None,
        model_service: ModelReviewService | None = None,
    ) -> None:
        self._reqs = req_service or RequirementReviewService()
        self._models = model_service or ModelReviewService()
        self._bridge = BindingBridgeService(model_service=self._models)

    def _safe_output_path(self, project_root: Path, output_path: str | Path) -> Path:
        return self._bridge._ensure_safe_output_path(project_root, output_path)

    def _load_spec(self, project_root: Path, spec_name: str) -> tuple[Path, ExpectedBehaviourSpec]:
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        spec = self._reqs.load_spec(handle.root_path, spec_name)
        return handle.root_path, spec

    def build_template_payload(
        self,
        project_root: str | Path,
        *,
        spec_name: str,
    ) -> dict[str, Any]:
        """Build a deterministic, human-fillable stateless check template payload without writing to disk."""
        _, spec = self._load_spec(Path(project_root), spec_name)

        entries: list[dict[str, Any]] = []
        for req in spec.requirements:
            auth_outcomes = [
                {
                    "claim_ref": f"expected_outcomes[{i}]",
                    "text": c.text,
                    "provenance": c.provenance.value,
                    "clarification_id": c.clarification_id,
                }
                for i, c in enumerate(req.expected_outcomes)
                if c.provenance in _AUTHORITATIVE_PROVENANCES
            ]
            action_auth = req.action.provenance in _AUTHORITATIVE_PROVENANCES
            has_ambiguities = bool(req.ambiguities)
            status_clear = req.status is RequirementStatus.CLEAR
            checkable = action_auth and bool(auth_outcomes) and status_clear and not has_ambiguities
            reason: str | None = None
            if req.status is RequirementStatus.CONFLICTING:
                reason = (
                    f"Requirement status is {req.status.value!r}. "
                    "Fix the conflicting requirement text and re-run 'featureguard requirements analyze'."
                )
            elif not status_clear:
                amb_part = (
                    f" ({len(req.ambiguities)} open ambiguity/question(s))"
                    if has_ambiguities
                    else ""
                )
                reason = (
                    f"Requirement status is {req.status.value!r}{amb_part}. "
                    f"Resolve with: 'featureguard requirements review {spec_name} --export-template clarifications.json' "
                    f"then 'featureguard requirements review {spec_name} --answer-file clarifications.json --overwrite'."
                )
            elif not action_auth:
                reason = f"Requirement action provenance is {req.action.provenance.value!r}, not authoritative."
            elif not auth_outcomes:
                reason = "Requirement has no authoritative expected_outcomes claim."
            elif has_ambiguities:
                reason = (
                    f"Requirement has {len(req.ambiguities)} open ambiguity/question(s). "
                    f"Resolve with: 'featureguard requirements review {spec_name} --export-template clarifications.json' "
                    f"then 'featureguard requirements review {spec_name} --answer-file clarifications.json --overwrite'."
                )

            suggested_status = (
                _suggest_status([o["text"] for o in auth_outcomes]) if checkable else None
            )
            conditions = [
                {
                    "claim_ref": f"preconditions[{i}]",
                    "text": c.text,
                    "provenance": c.provenance.value,
                    "clarification_id": c.clarification_id,
                    "attested": False,
                    "rationale": "",
                }
                for i, c in enumerate(req.preconditions)
                if c.provenance in _AUTHORITATIVE_PROVENANCES
            ] + [
                {
                    "claim_ref": f"constraints[{i}]",
                    "text": c.text,
                    "provenance": c.provenance.value,
                    "clarification_id": c.clarification_id,
                    "attested": False,
                    "rationale": "",
                }
                for i, c in enumerate(req.constraints)
                if c.provenance in _AUTHORITATIVE_PROVENANCES
            ]
            entries.append(
                {
                    "requirement_id": req.requirement_id,
                    "requirement_text": req.source_span.excerpt,
                    "checkable": checkable,
                    "not_checkable_reason": reason,
                    "authoritative_outcome_claims": auth_outcomes,
                    "conditions": conditions,
                    "suggested_status": suggested_status,
                    "decision": None,
                    "outcome_claim_ref": None,
                    "method": None,
                    "path": None,
                    "query": {},
                    "headers": {},
                    "body": None,
                    "env_refs": {},
                    "expected_status": None,
                }
            )

        template: dict[str, Any] = {
            "schema_version": CHECKS_TEMPLATE_SCHEMA_VERSION,
            "spec_name": spec_name,
            "spec_id": spec.spec_id,
            "original_text_sha256": spec.original_text_sha256,
            "normalized_text_sha256": spec.normalized_text_sha256,
            "checks": entries,
        }
        return template

    def export_template(
        self,
        project_root: str | Path,
        *,
        spec_name: str,
        output_path: str | Path,
    ) -> dict[str, Any]:
        """Export a deterministic, human-fillable stateless check template JSON."""
        root, _ = self._load_spec(Path(project_root), spec_name)
        target = self._safe_output_path(root, output_path)
        template = self.build_template_payload(root, spec_name=spec_name)
        try:
            write_atomic_json_file(target, template, overwrite=False)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return template

    def build_checks(
        self,
        project_root: str | Path,
        *,
        spec_name: str,
        file_path: str | Path,
        reviewer_id: str,
        confirm: bool,
        candidate_name: str,
        bindings_name: str,
        bindings_out: str | Path,
    ) -> dict[str, Any]:
        """Validate a filled checks form and write an unapproved candidate model and pending bindings."""
        if confirm is not True:
            raise ServiceValidationError(
                "Building stateless checks requires explicit confirm=True (--confirm)."
            )
        if not isinstance(reviewer_id, str) or not reviewer_id.strip():
            raise ServiceValidationError("reviewer_id must be a non-empty string.")
        if not isinstance(candidate_name, str) or not candidate_name.strip():
            raise ServiceValidationError("candidate_name must be a non-empty string.")
        if not isinstance(bindings_name, str) or not bindings_name.strip():
            raise ServiceValidationError("bindings_name must be a non-empty string.")
        try:
            validate_safe_relative_name(candidate_name, label="candidate_name")
        except ProjectError as exc:
            raise ServiceValidationError(f"Invalid candidate_name: {exc}") from exc
        try:
            validate_safe_relative_name(bindings_name, label="bindings_name")
        except ProjectError as exc:
            raise ServiceValidationError(f"Invalid bindings_name: {exc}") from exc

        root, spec = self._load_spec(Path(project_root), spec_name)
        handle = open_project(root)
        target_bindings_out = self._safe_output_path(root, bindings_out)

        if not target_bindings_out.parent.is_dir():
            raise ServiceValidationError(
                f"Output folder for --bindings-out does not exist: {target_bindings_out.parent}"
            )
        if artifact_exists(root, ArtifactCategory.MODELS, candidate_name):
            raise ServiceValidationError(
                f"Candidate model {candidate_name!r} already exists; refusing to overwrite."
            )
        if artifact_exists(root, ArtifactCategory.BINDINGS, bindings_name):
            raise ServiceValidationError(
                f"Bindings artifact {bindings_name!r} already exists; refusing to overwrite."
            )
        if target_bindings_out.exists():
            raise ServiceValidationError(
                f"Output file {target_bindings_out.name!r} already exists; refusing to overwrite."
            )

        form = _read_strict_json(Path(file_path))
        extra_top = sorted(set(form.keys()) - _TOP_LEVEL_KEYS)
        missing_top = sorted(_TOP_LEVEL_KEYS - set(form.keys()))
        if extra_top or missing_top:
            raise ServiceValidationError(
                f"Checks form keys mismatch (missing={missing_top}, unknown={extra_top})."
            )
        if form.get("schema_version") != CHECKS_TEMPLATE_SCHEMA_VERSION:
            raise ServiceValidationError(
                f"Unsupported checks form schema_version {form.get('schema_version')!r}."
            )
        if (
            form.get("spec_id") != spec.spec_id
            or form.get("original_text_sha256") != spec.original_text_sha256
            or form.get("normalized_text_sha256") != spec.normalized_text_sha256
        ):
            raise ServiceValidationError(
                "Checks form does not match the current persisted specification hashes."
            )

        raw_checks = form.get("checks")
        if not isinstance(raw_checks, list):
            raise ServiceValidationError("Checks form 'checks' must be a JSON array.")

        req_by_id = {r.requirement_id: r for r in spec.requirements}
        seen_req_ids: set[str] = set()
        transitions: list[StateTransition] = []
        bindings_map: dict[str, ActionBinding] = {}
        checked_ids: list[str] = []
        skipped_ids: list[str] = []

        for idx, entry in enumerate(raw_checks):
            if not isinstance(entry, dict):
                raise ServiceValidationError(f"checks[{idx}] must be a JSON object.")
            extra_keys = sorted(set(entry.keys()) - _CHECK_ENTRY_KEYS - _OPTIONAL_CHECK_ENTRY_KEYS)
            missing_keys = sorted(_CHECK_ENTRY_KEYS - set(entry.keys()))
            if extra_keys or missing_keys:
                raise ServiceValidationError(
                    f"checks[{idx}] keys mismatch (missing={missing_keys}, unknown={extra_keys})."
                )
            req_id = entry.get("requirement_id")
            if not isinstance(req_id, str) or req_id not in req_by_id:
                raise ServiceValidationError(f"checks[{idx}]: unknown requirement_id {req_id!r}.")
            if req_id in seen_req_ids:
                raise ServiceValidationError(f"Duplicate entry for requirement {req_id!r}.")
            seen_req_ids.add(req_id)

            req = req_by_id[req_id]
            decision = entry.get("decision")
            if decision not in ("check", "skip"):
                raise ServiceValidationError(
                    f"{req_id}: decision must be 'check' or 'skip', got {decision!r}."
                )
            if decision == "skip":
                skipped_ids.append(req_id)
                continue

            auth_outcomes = {
                f"expected_outcomes[{i}]": c
                for i, c in enumerate(req.expected_outcomes)
                if c.provenance in _AUTHORITATIVE_PROVENANCES
            }
            if req.status is RequirementStatus.CONFLICTING:
                raise ServiceValidationError(
                    f"{req_id}: status is {req.status.value!r} and cannot be checked. "
                    "Fix the conflicting requirement text and re-run 'featureguard requirements analyze'."
                )
            if req.status is not RequirementStatus.CLEAR:
                raise ServiceValidationError(
                    f"{req_id}: status is {req.status.value!r} and cannot be checked. "
                    f"Resolve with: 'featureguard requirements review {spec_name} --export-template clarifications.json' "
                    f"then 'featureguard requirements review {spec_name} --answer-file clarifications.json --overwrite'."
                )
            if req.action.provenance not in _AUTHORITATIVE_PROVENANCES:
                raise ServiceValidationError(
                    f"{req_id}: action claim is not authoritative and cannot be checked."
                )
            if not auth_outcomes:
                raise ServiceValidationError(
                    f"{req_id}: has no authoritative expected_outcomes claim and cannot be checked."
                )
            if req.ambiguities:
                raise ServiceValidationError(
                    f"{req_id}: has {len(req.ambiguities)} open ambiguity/question(s) and cannot be checked. "
                    f"Resolve with: 'featureguard requirements review {spec_name} --export-template clarifications.json' "
                    f"then 'featureguard requirements review {spec_name} --answer-file clarifications.json --overwrite'."
                )

            outcome_ref = entry.get("outcome_claim_ref")
            if not isinstance(outcome_ref, str) or outcome_ref not in auth_outcomes:
                raise ServiceValidationError(
                    f"{req_id}: outcome_claim_ref {outcome_ref!r} is not an authoritative outcome claim."
                )
            outcome_claim = auth_outcomes[outcome_ref]

            raw_method = entry.get("method")
            if not isinstance(raw_method, str) or raw_method.strip().upper() not in _ALLOWED_METHODS:
                raise ServiceValidationError(
                    f"{req_id}: method must be one of {sorted(_ALLOWED_METHODS)}."
                )
            method = raw_method.strip().upper()

            path = _validate_path(req_id, entry.get("path"))

            try:
                query = dict(_freeze_str_map(f"{req_id}.query", entry.get("query")))
                _validate_query_params(query)
                headers = dict(_freeze_str_map(f"{req_id}.headers", entry.get("headers")))
                _validate_headers(headers)
            except ValueError as exc:
                raise ServiceValidationError(str(exc)) from exc

            body = entry.get("body")
            _reject_body_secrets(req_id, body)
            env_refs = _validate_env_refs(req_id, entry.get("env_refs"))

            exp_status = entry.get("expected_status")
            if isinstance(exp_status, bool) or not isinstance(exp_status, int) or not (100 <= exp_status <= 599):
                raise ServiceValidationError(
                    f"{req_id}: expected_status must be an integer HTTP status (100-599)."
                )

            # Convert {{env:NAME}} inside sensitive headers to {{NAME}} + env_refs (matching M22.4)
            headers_out: dict[str, str] = {}
            for hk, hv in sorted(headers.items()):
                _check_stray_braces(f"{req_id}.headers", hk, hv)
                if hk.lower() in _SENSITIVE_HEADER_KEYS:
                    def _env_to_var(m: re.Match[str], _refs: dict[str, str] = env_refs) -> str:
                        var_name = m.group(1)
                        _refs[var_name] = f"env:{var_name}"
                        return f"{{{{{var_name}}}}}"

                    headers_out[hk] = _ENV_MUSTACHE_RE.sub(_env_to_var, hv)
                else:
                    headers_out[hk] = hv

            tid = f"T-{req_id}"
            binding_obj = ActionBinding(
                transition_id=tid,
                method=method,
                path_template=path,
                query_params=query,
                headers=headers_out,
                body_template=body,
                origin=BindingOrigin.USER_EXPLICIT,
                approval_status=BindingApprovalStatus.PENDING_APPROVAL,
                env_refs=env_refs,
            )

            # M27: optional reviewer-attested preconditions / constraints (default False)
            raw_conditions = entry.get("conditions", [])
            if not isinstance(raw_conditions, list):
                raise ServiceValidationError(f"{req_id}: 'conditions' must be a JSON array.")
            attestable_claims = {
                f"preconditions[{i}]": c
                for i, c in enumerate(req.preconditions)
                if c.provenance in _AUTHORITATIVE_PROVENANCES
            }
            attestable_claims.update(
                {
                    f"constraints[{i}]": c
                    for i, c in enumerate(req.constraints)
                    if c.provenance in _AUTHORITATIVE_PROVENANCES
                }
            )
            attestations: list[ConstraintAttestation] = []
            seen_cond_refs: set[str] = set()
            req_sha: str | None = None
            req_summary = {
                "method": method,
                "path": path,
                "query": query,
                "headers": headers_out,
                "body": body,
            }
            for c_idx, c_item in enumerate(raw_conditions):
                if not isinstance(c_item, dict):
                    raise ServiceValidationError(f"{req_id}.conditions[{c_idx}] must be a JSON object.")
                c_extra = sorted(set(c_item.keys()) - _CONDITION_ENTRY_KEYS)
                c_missing = sorted(_CONDITION_ENTRY_KEYS - set(c_item.keys()))
                if c_extra or c_missing:
                    raise ServiceValidationError(
                        f"{req_id}.conditions[{c_idx}] keys mismatch (missing={c_missing}, unknown={c_extra})."
                    )
                cref = c_item.get("claim_ref")
                if not isinstance(cref, str) or _ATTESTABLE_REF_RE.fullmatch(cref) is None:
                    raise ServiceValidationError(
                        f"{req_id}.conditions[{c_idx}]: invalid claim_ref {cref!r}; only 'preconditions[i]' and 'constraints[i]' may be attested."
                    )
                if cref not in attestable_claims:
                    raise ServiceValidationError(
                        f"{req_id}.conditions[{c_idx}]: claim_ref {cref!r} is not an authoritative precondition or constraint."
                    )
                if cref in seen_cond_refs:
                    raise ServiceValidationError(
                        f"{req_id}.conditions: duplicate claim_ref {cref!r}."
                    )
                seen_cond_refs.add(cref)
                attested_flag = c_item.get("attested")
                if not isinstance(attested_flag, bool):
                    raise ServiceValidationError(
                        f"{req_id}.conditions[{c_idx}]: 'attested' must be a boolean."
                    )
                rationale = c_item.get("rationale", "")
                if not isinstance(rationale, str):
                    raise ServiceValidationError(
                        f"{req_id}.conditions[{c_idx}]: 'rationale' must be a string."
                    )
                if attested_flag:
                    if req_sha is None:
                        req_sha = compute_bound_request_sha256(binding_obj, None)
                    src = attestable_claims[cref]
                    attestations.append(
                        ConstraintAttestation(
                            claim_ref=cref,
                            source_claim=ClaimSourceRef(
                                req_id,
                                cref,
                                src.provenance,
                                src.clarification_id,
                            ),
                            request_sha256=req_sha,
                            rationale=rationale.strip(),
                            claim_text=src.text,
                            request_summary=req_summary,
                        )
                    )

            transitions.append(
                StateTransition(
                    transition_id=tid,
                    name=f"Check {req_id}",
                    entity_name=None,
                    action_claim=ClaimSourceRef(
                        req_id,
                        "action",
                        req.action.provenance,
                        req.action.clarification_id,
                    ),
                    expected_statuses=(
                        ExpectedStatusSpec(
                            exp_status,
                            ClaimSourceRef(
                                req_id,
                                outcome_ref,
                                outcome_claim.provenance,
                                outcome_claim.clarification_id,
                            ),
                        ),
                    ),
                    constraint_attestations=tuple(attestations),
                )
            )
            bindings_map[tid] = binding_obj
            checked_ids.append(req_id)

        missing_reqs = sorted(set(req_by_id.keys()) - seen_req_ids)
        if missing_reqs:
            raise ServiceValidationError(
                f"Checks form is missing requirement entries: {missing_reqs}."
            )
        if not transitions:
            raise ServiceValidationError(
                "Checks form has zero 'check' entries; at least one requirement must be checked."
            )

        limits = handle.config.stateflow_limits
        model = StateModel(
            model_id=f"SM-{candidate_name}",
            spec_id=spec.spec_id,
            entities=(),
            variables=(),
            transitions=tuple(transitions),
        )
        validation = validate_state_model(model, spec=spec, limits=limits)
        if not validation.is_valid:
            err_msgs = "; ".join(f"{i.code}: {i.message}" for i in validation.issues)
            raise ServiceValidationError(f"Generated stateless model failed validation: {err_msgs}")

        base_assessments = reconcile_element_assessments(model, ())
        assessments: tuple[ElementSupportAssessment, ...] = tuple(
            ElementSupportAssessment(
                element_kind=a.element_kind,
                element_id=a.element_id,
                source_claims=a.source_claims,
                proposal_origin=ProposalOrigin.USER_AUTHORED,
                semantic_support=SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
                support_explanation=f"Authored via checks build by {reviewer_id.strip()}.",
            )
            for a in base_assessments
        )
        canonical_model_sha = canonical_state_model_sha256(model)
        assessments_sha = compute_support_assessments_sha256(assessments)
        limits_fp = compute_limits_fingerprint(limits)
        candidate_id = f"CAND-{spec.spec_id}-v1-{canonical_model_sha[:12]}"
        approval_fp = compute_approval_fingerprint(
            canonical_model_sha256=canonical_model_sha,
            support_assessments_sha256=assessments_sha,
            spec_id=spec.spec_id,
            original_text_sha256=spec.original_text_sha256,
            normalized_text_sha256=spec.normalized_text_sha256,
            candidate_id=candidate_id,
            candidate_version=1,
            limits_fingerprint=limits_fp,
        )
        cand_result = StateModelEnrichmentResult(
            candidate_id=candidate_id,
            parent_candidate_id=None,
            candidate_version=1,
            lifecycle_state=CandidateLifecycleState.AWAITING_REVIEW,
            model=model,
            validation=validation,
            element_assessments=assessments,
            approval_fingerprint=approval_fp,
        )

        # Persist only after every validation succeeded; clean up only newly created files on failure.
        created_paths: list[Path] = []
        try:
            model_path = save_artifact(
                root,
                ArtifactCategory.MODELS,
                candidate_name,
                serialize_enrichment_result(cand_result),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=False,
            )
            created_paths.append(model_path)
            bindings_path = self._models.save_bindings(
                root,
                bindings_map,
                bindings_name=bindings_name,
                overwrite=False,
            )
            if isinstance(bindings_path, Path):
                created_paths.append(bindings_path)
            else:
                created_paths.append(root / ArtifactCategory.BINDINGS.value / f"{bindings_name}.json")
            bindings_payload = {
                "action_bindings": serialize_action_bindings(bindings_map),
                "initial_setup": None,
            }
            write_atomic_json_file(target_bindings_out, bindings_payload, overwrite=False)
            created_paths.append(target_bindings_out)
        except Exception as exc:
            for p in reversed(created_paths):
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass
            if isinstance(exc, ProjectError):
                raise ServiceValidationError(str(exc)) from exc
            raise

        approved_bindings_name = f"{bindings_name}_approved"
        next_commands = [
            f"featureguard model approve {candidate_name} --spec {spec_name} --export-template assessments.json",
            f"Review assessments.json (set decision='confirm'), then: featureguard model approve {candidate_name} --spec {spec_name} --reviewer {reviewer_id.strip()} --assessments-file assessments.json",
            f"Edit {target_bindings_out} to set approval_status to 'approved', then: featureguard bindings import --file {target_bindings_out} --name {approved_bindings_name}",
            f"featureguard verify --spec {spec_name} --candidate {candidate_name} --approval approval --bindings {approved_bindings_name} --target <url>",
        ]
        return {
            "candidate_name": candidate_name,
            "candidate_id": candidate_id,
            "lifecycle_state": cand_result.lifecycle_state.value,
            "bindings_name": bindings_name,
            "bindings_out": str(target_bindings_out),
            "bindings_approval_status": BindingApprovalStatus.PENDING_APPROVAL.value,
            "checked_requirement_ids": checked_ids,
            "skipped_requirement_ids": skipped_ids,
            "next_commands": next_commands,
        }
