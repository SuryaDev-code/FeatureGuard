"""Verified read-only M20 -> M6 binding mapping template service (M22.2).

Verifies the complete M20 provenance chain (contract freshness, review record
presence & integrity, and full bundle rebuild digest equality) before writing
a deterministic, unresolved mapping template JSON file.

Zero matching, zero scoring, zero suggestions, zero ActionBinding creation,
zero network access, and never writes into ``bindings/``, ``approvals/``, or
``artifacts/``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from featureguard.contracts import (
    BINDING_MAPPING_SCHEMA_VERSION,
    BindingMappingRecord,
    ContractDraftReviewRecord,
    ContractImportStalenessStatus,
    MappingDecision,
    MappingDecisionKind,
    ParameterLocation,
    build_import_bundle,
    deserialize_binding_mapping,
    serialize_binding_mapping,
)
from featureguard.contracts.import_bundle import FORBIDDEN_SECRET_KEYS
from featureguard.project import (
    ArtifactCategory,
    ProjectError,
    ProjectNotFoundError,
    artifact_exists,
    list_artifacts,
    load_artifact,
    open_project,
    write_atomic_json_file,
    save_artifact,
)
from featureguard.services.contract_service import ContractService
from featureguard.services.errors import (
    ServiceApprovalError,
    ServiceNotFoundError,
    ServiceValidationError,
)
from featureguard.services.model_service import ModelReviewService
from featureguard.services.serialization import (
    _SENSITIVE_HEADER_KEYS,
    serialize_action_bindings,
)
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
)

_FORBIDDEN_OUTPUT_CATEGORIES = tuple(ArtifactCategory)
_MAX_TEMPLATE_BYTES = 4 * 1024 * 1024
_PLACEHOLDER_ONLY_RE = re.compile(r"\{\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}\}")
_PLACEHOLDER_HEADER_RE = re.compile(
    r"(?:Bearer\s+)?\{\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}\}", re.IGNORECASE
)
_ENV_DOLLAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_ENV_MUSTACHE_RE = re.compile(r"\{\{env:([A-Za-z_][A-Za-z0-9_]*)\}\}")
_PATH_PARAM_BRACE_RE = re.compile(r"\{([^{}\s]+)\}")
_SINGLE_BRACE_RE = re.compile(r"(?<!\{)\{[^{}\s]+\}(?!\})")
_VALID_MUSTACHE_RE = re.compile(r"\{\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}\}")
_DECISION_ENTRY_KEYS = frozenset(
    {
        "transition_id",
        "decision",
        "operation_id",
        "payload_draft_id",
        "path_params",
        "query_params",
        "headers",
        "extract_vars",
    }
)


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ServiceValidationError(f"Duplicate JSON key {k!r} in filled template.")
        out[k] = v
    return out


def _read_strict_json(path: Path, *, max_bytes: int = _MAX_TEMPLATE_BYTES) -> dict[str, Any]:
    if not path.is_file():
        raise ServiceNotFoundError(f"Filled mapping template not found: {path.name!r}.")
    try:
        size = path.stat().st_size
        if size > max_bytes:
            raise ServiceValidationError(
                f"Filled mapping template exceeds max size ({max_bytes} bytes)."
            )
        raw_text = path.read_bytes().decode("utf-8")
        obj = json.loads(raw_text, object_pairs_hook=_no_duplicate_keys_hook)
    except ServiceValidationError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ServiceValidationError(f"Invalid filled mapping template JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise ServiceValidationError("Filled mapping template must be a JSON object.")
    return obj


def _check_operation_security(
    op_info: dict[str, Any],
    headers: dict[str, str],
    query_params: dict[str, str],
) -> list[str]:
    schemes = op_info.get("security_schemes", [])
    if not schemes:
        return []
    hdr_lower = {k.lower(): v for k, v in headers.items()}
    qry_lower = {k.lower(): v for k, v in query_params.items()}
    credential_mapped = False

    for sc in schemes:
        stype = sc.get("scheme_type")
        if stype == "http" and (sc.get("http_scheme") or "").lower() in {"bearer", "basic"}:
            if "authorization" in hdr_lower:
                credential_mapped = True
                if _PLACEHOLDER_HEADER_RE.fullmatch(hdr_lower["authorization"].strip()) is None:
                    raise ServiceValidationError(
                        "Header 'Authorization' matching security scheme must use a '{{var}}' placeholder."
                    )
        elif stype == "apiKey":
            loc = sc.get("location")
            pname = (sc.get("header_or_param_name") or "").lower()
            if pname and pname in hdr_lower:
                if _PLACEHOLDER_HEADER_RE.fullmatch(hdr_lower[pname].strip()) is None:
                    raise ServiceValidationError(
                        f"Header {sc.get('header_or_param_name')!r} matching apiKey scheme "
                        "must use a '{{var}}' placeholder."
                    )
                if loc == "header":
                    credential_mapped = True
            if pname and pname in qry_lower:
                if _PLACEHOLDER_ONLY_RE.fullmatch(qry_lower[pname].strip()) is None:
                    raise ServiceValidationError(
                        f"Query parameter {sc.get('header_or_param_name')!r} matching apiKey scheme "
                        "must use a '{{var}}' placeholder."
                    )
                if loc == "query":
                    credential_mapped = True
            if loc == "cookie" and "cookie" in hdr_lower:
                if _PLACEHOLDER_HEADER_RE.fullmatch(hdr_lower["cookie"].strip()) is None:
                    raise ServiceValidationError(
                        "Header 'Cookie' matching apiKey cookie scheme must use a '{{var}}' placeholder."
                    )
                credential_mapped = True

    if not credential_mapped:
        return [
            f"Operation {op_info.get('operation_id')!r} declares security scheme(s) "
            "but no matching credential placeholder is mapped."
        ]
    return []


def _convert_secret_body_placeholders(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if (
                isinstance(k, str)
                and k.strip().lower() in FORBIDDEN_SECRET_KEYS
                and isinstance(v, str)
            ):
                m = _ENV_DOLLAR_RE.fullmatch(v)
                if m is not None:
                    out[k] = f"{{{{env:{m.group(1)}}}}}"
                    continue
            out[k] = _convert_secret_body_placeholders(v)
        return out
    if isinstance(value, list):
        return [_convert_secret_body_placeholders(item) for item in value]
    return value


def _validate_mapping_decisions(
    raw_decisions: Any,
    expected: dict[str, Any],
) -> tuple[list[MappingDecision], list[str]]:
    """Apply all M22.3 decision validation rules against a freshly verified template."""
    if not isinstance(raw_decisions, list):
        raise ServiceValidationError("Filled mapping template 'decisions' must be a list.")

    expected_tids = {d["transition_id"] for d in expected["decisions"]}
    ops_by_id = {op["operation_id"]: op for op in expected["operations"]}

    seen_tids: set[str] = set()
    parsed_decisions: list[MappingDecision] = []
    warnings: list[str] = []

    for entry in raw_decisions:
        if not isinstance(entry, dict):
            raise ServiceValidationError("Each decision entry must be a JSON object.")
        unknown = set(entry.keys()) - _DECISION_ENTRY_KEYS
        if unknown:
            raise ServiceValidationError(
                f"Unknown field(s) in mapping decision: {sorted(unknown)}."
            )
        tid = entry.get("transition_id")
        if not isinstance(tid, str) or tid not in expected_tids:
            raise ServiceValidationError(
                f"Unknown transition_id {tid!r} not present in verified candidate model."
            )
        if tid in seen_tids:
            raise ServiceValidationError(f"Duplicate mapping decision for transition_id {tid!r}.")
        seen_tids.add(tid)

        dec_val = entry.get("decision")
        if dec_val not in {"mapped", "unmapped"}:
            raise ServiceApprovalError(
                f"Decision for transition {tid!r} must be 'mapped' or 'unmapped' (got {dec_val!r})."
            )
        dec_kind = MappingDecisionKind(dec_val)

        if dec_kind is MappingDecisionKind.MAPPED:
            op_id = entry.get("operation_id")
            if not isinstance(op_id, str) or op_id not in ops_by_id:
                raise ServiceValidationError(
                    f"Transition {tid!r} references unknown operation_id {op_id!r}."
                )
            op_info = ops_by_id[op_id]
            valid_drafts = op_info["valid_payload_draft_ids"]
            pd_id = entry.get("payload_draft_id")
            if valid_drafts:
                if not isinstance(pd_id, str) or pd_id not in valid_drafts:
                    raise ServiceValidationError(
                        f"Transition {tid!r} must select payload_draft_id from approved valid drafts."
                    )
            elif pd_id is not None:
                raise ServiceValidationError(
                    f"Transition {tid!r} must set payload_draft_id to null (operation has no valid drafts)."
                )

            p_params = entry.get("path_params", {})
            if not isinstance(p_params, dict):
                raise ServiceValidationError(f"path_params for {tid!r} must be an object.")
            expected_pnames = set(op_info["path_param_names"])
            if set(p_params.keys()) != expected_pnames:
                raise ServiceValidationError(
                    f"path_params keys for transition {tid!r} must equal {sorted(expected_pnames)}."
                )

            q_params = entry.get("query_params", {})
            hdrs = entry.get("headers", {})
            if not isinstance(q_params, dict) or not isinstance(hdrs, dict):
                raise ServiceValidationError(
                    f"query_params and headers for {tid!r} must be objects."
                )
            warnings.extend(_check_operation_security(op_info, hdrs, q_params))

            try:
                parsed_decisions.append(
                    MappingDecision(
                        transition_id=tid,
                        decision=dec_kind,
                        operation_id=op_id,
                        payload_draft_id=pd_id,
                        path_params=p_params,
                        query_params=q_params,
                        headers=hdrs,
                        extract_vars=entry.get("extract_vars", {}),
                    )
                )
            except ValueError as exc:
                raise ServiceValidationError(str(exc)) from exc
        else:
            try:
                parsed_decisions.append(
                    MappingDecision(
                        transition_id=tid,
                        decision=dec_kind,
                        operation_id=entry.get("operation_id"),
                        payload_draft_id=entry.get("payload_draft_id"),
                        path_params=entry.get("path_params", {}),
                        query_params=entry.get("query_params", {}),
                        headers=entry.get("headers", {}),
                        extract_vars=entry.get("extract_vars", {}),
                    )
                )
            except ValueError as exc:
                raise ServiceValidationError(str(exc)) from exc

    missing = sorted(expected_tids - seen_tids)
    if missing:
        raise ServiceValidationError(
            f"Missing mapping decision(s) for transition(s): {missing}."
        )

    return parsed_decisions, warnings


def compute_transitions_sha256(transitions: tuple[Any, ...]) -> str:
    """Canonical SHA-256 over sorted transition identity & action claim refs."""
    canonical = [
        {
            "transition_id": t.transition_id,
            "name": t.name,
            "entity_name": t.entity_name,
            "requirement_id": t.action_claim.requirement_id,
            "claim_ref": t.action_claim.claim_ref,
        }
        for t in sorted(transitions, key=lambda item: item.transition_id)
    ]
    encoded = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class BindingBridgeService:
    """Read-only verification & template exporter for M20 -> M6 binding mapping."""

    def __init__(
        self,
        *,
        contract_service: ContractService | None = None,
        model_service: ModelReviewService | None = None,
    ) -> None:
        self._contracts = contract_service or ContractService()
        self._models = model_service or ModelReviewService()

    def _open_handle(self, project_root: str | Path) -> Any:
        try:
            return open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def _find_review_by_sha256(
        self,
        root: Path,
        target_sha256: str,
    ) -> ContractDraftReviewRecord:
        for info in list_artifacts(root, ArtifactCategory.APPROVALS):
            try:
                rec = self._contracts.load_review(root, info.name)
            except (ServiceNotFoundError, ServiceValidationError, ServiceApprovalError):
                continue
            if rec.content_sha256() == target_sha256:
                return rec
        raise ServiceApprovalError(
            "No valid review record in approvals/ matches bundle.review_sha256."
        )

    def _ensure_safe_output_path(self, root: Path, output_path: str | Path) -> Path:
        target = Path(output_path).resolve(strict=False)
        root_resolved = root.resolve(strict=True)
        for cat in _FORBIDDEN_OUTPUT_CATEGORIES:
            cat_dir = (root_resolved / cat.value).resolve(strict=False)
            if target.is_relative_to(cat_dir):
                raise ServiceValidationError(
                    f"Output path must not be inside project '{cat.value}/' directory."
                )
        if target.exists():
            raise ServiceValidationError(
                f"Output file {target.name!r} already exists; refusing to overwrite."
            )
        return target

    def _build_verified_template(
        self,
        root: Path,
        *,
        candidate_name: str,
        import_name: str,
        contract_name: str,
    ) -> dict[str, Any]:
        # 1. Load bundle & verify contract staleness is CURRENT
        bundle = self._contracts.load_import_bundle(root, import_name)
        staleness = self._contracts.check_import_staleness(
            root, import_name, contract_name=contract_name
        )
        if staleness.status is not ContractImportStalenessStatus.CURRENT:
            raise ServiceApprovalError(
                f"Import bundle {import_name!r} is not CURRENT for contract "
                f"{contract_name!r} (status={staleness.status.value}): {staleness.message}"
            )
        contract = self._contracts.load_contract(root, contract_name)

        # 2. Find matching review record in approvals/ by exact content_sha256
        review = self._find_review_by_sha256(root, bundle.review_sha256)

        # 3. Load draft set & rebuild bundle with stored importer_id and imported_at
        draft_set = self._contracts.load_draft_set(root, bundle.draft_set_name)
        try:
            rebuilt = build_import_bundle(
                contract_id=contract.contract_id,
                contract_sha256=contract.content_sha256(),
                draft_set_name=bundle.draft_set_name,
                draft_set_payload=draft_set,
                review=review,
                importer_id=bundle.importer_id,
                imported_at=bundle.imported_at,
            )
        except ValueError as exc:
            raise ServiceApprovalError(
                f"Import bundle {import_name!r} failed rebuild verification: {exc}"
            ) from exc

        if rebuilt.content_sha256() != bundle.content_sha256():
            raise ServiceApprovalError(
                f"Import bundle {import_name!r} content_sha256 does not match rebuilt bundle "
                "(edited or inconsistent bundle detected)."
            )

        # 4. Load candidate StateModel with at least one transition
        candidate = self._models.load_candidate(root, candidate_name)
        if candidate.model is None or not candidate.model.transitions:
            raise ServiceValidationError(
                f"Candidate model {candidate_name!r} must have a StateModel with at least one transition."
            )

        # 5. Build deterministic template (no matching, scoring, suggestions, or new timestamps)
        ops_by_id = {op.operation_id: op for op in contract.operations}
        sec_by_name = {s.name: s for s in contract.security_schemes}

        valid_payload_ids_by_op: dict[str, list[str]] = {}
        for pd in bundle.approved_payload_drafts:
            if pd.get("category") != "valid":
                continue
            prov = pd.get("provenance")
            op_id = prov.get("operation_id") if isinstance(prov, dict) else None
            did = pd.get("draft_id")
            if isinstance(op_id, str) and isinstance(did, str):
                valid_payload_ids_by_op.setdefault(op_id, []).append(did)

        operations_list: list[dict[str, Any]] = []
        for tmpl in sorted(bundle.binding_templates, key=lambda t: str(t.get("operation_id", ""))):
            op_id = str(tmpl.get("operation_id", ""))
            op = ops_by_id.get(op_id)
            path_param_names = (
                sorted(p.name for p in op.parameters if p.location is ParameterLocation.PATH)
                if op is not None
                else []
            )
            sec_details = (
                [
                    sec_by_name[sname].to_dict()
                    for sname in sorted(op.security_schemes)
                    if sname in sec_by_name
                ]
                if op is not None
                else []
            )
            operations_list.append(
                {
                    "operation_id": op_id,
                    "method": tmpl.get("method"),
                    "path": tmpl.get("path"),
                    "path_param_names": path_param_names,
                    "security_schemes": sec_details,
                    "valid_payload_draft_ids": sorted(valid_payload_ids_by_op.get(op_id, [])),
                }
            )

        transitions_sha = compute_transitions_sha256(candidate.model.transitions)
        return {
            "schema_version": BINDING_MAPPING_SCHEMA_VERSION,
            "candidate_id": candidate.candidate_id,
            "candidate_version": candidate.candidate_version,
            "transitions_sha256": transitions_sha,
            "import_name": import_name,
            "import_content_sha256": bundle.content_sha256(),
            "contract_id": contract.contract_id,
            "contract_sha256": contract.content_sha256(),
            "operations": operations_list,
            "decisions": [
                {
                    "transition_id": t.transition_id,
                    "decision": None,
                    "operation_id": None,
                    "payload_draft_id": None,
                    "path_params": {},
                    "query_params": {},
                    "headers": {},
                    "extract_vars": {},
                }
                for t in sorted(candidate.model.transitions, key=lambda item: item.transition_id)
            ],
        }

    def export_mapping_template(
        self,
        project_root: str | Path,
        *,
        candidate_name: str,
        import_name: str,
        contract_name: str,
        output_path: str | Path,
    ) -> dict[str, Any]:
        """Verify full M20 chain and write a deterministic unresolved mapping template."""
        handle = self._open_handle(project_root)
        root = handle.root_path
        template = self._build_verified_template(
            root,
            candidate_name=candidate_name,
            import_name=import_name,
            contract_name=contract_name,
        )
        target = self._ensure_safe_output_path(root, output_path)
        try:
            write_atomic_json_file(target, template, overwrite=False)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return template

    def record_mapping(
        self,
        project_root: str | Path,
        *,
        candidate_name: str,
        import_name: str,
        contract_name: str,
        filled_template_path: str | Path,
        reviewer_id: str,
        record_name: str,
        confirm: bool,
    ) -> tuple[BindingMappingRecord, Path, tuple[str, ...]]:
        """Validate a human-filled mapping template and persist an immutable record in approvals/."""
        if confirm is not True:
            raise ServiceApprovalError(
                "Recording a binding mapping requires explicit confirm=True."
            )
        handle = self._open_handle(project_root)
        root = handle.root_path

        expected = self._build_verified_template(
            root,
            candidate_name=candidate_name,
            import_name=import_name,
            contract_name=contract_name,
        )
        filled = _read_strict_json(Path(filled_template_path))

        # Every field except 'decisions' must match the freshly rebuilt template exactly
        if set(filled.keys()) != set(expected.keys()):
            raise ServiceValidationError(
                "Filled mapping template fields do not match the expected verified template."
            )
        for key in expected:
            if key == "decisions":
                continue
            if filled[key] != expected[key]:
                raise ServiceApprovalError(
                    f"Filled mapping template field {key!r} does not match freshly verified template."
                )

        parsed_decisions, warnings = _validate_mapping_decisions(filled.get("decisions"), expected)

        try:
            record = BindingMappingRecord(
                candidate_id=expected["candidate_id"],
                candidate_version=expected["candidate_version"],
                transitions_sha256=expected["transitions_sha256"],
                import_name=expected["import_name"],
                import_content_sha256=expected["import_content_sha256"],
                contract_id=expected["contract_id"],
                contract_sha256=expected["contract_sha256"],
                reviewer_id=reviewer_id,
                reviewed_at=datetime.now(timezone.utc),
                decisions=tuple(parsed_decisions),
            )
        except ValueError as exc:
            raise ServiceValidationError(str(exc)) from exc

        try:
            saved = save_artifact(
                root,
                ArtifactCategory.APPROVALS,
                record_name,
                serialize_binding_mapping(record),
                schema_version=BINDING_MAPPING_SCHEMA_VERSION,
                overwrite=False,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return record, saved, tuple(warnings)

    def load_mapping(
        self,
        project_root: str | Path,
        record_name: str,
    ) -> BindingMappingRecord:
        """Load and strictly verify a persisted ``BindingMappingRecord`` from approvals/."""
        handle = self._open_handle(project_root)
        root = handle.root_path
        if not artifact_exists(root, ArtifactCategory.APPROVALS, record_name):
            raise ServiceNotFoundError(f"Binding mapping record {record_name!r} not found.")
        try:
            payload = load_artifact(
                root,
                ArtifactCategory.APPROVALS,
                record_name,
                expected_schema_version=BINDING_MAPPING_SCHEMA_VERSION,
            )
            return deserialize_binding_mapping(payload)
        except (ProjectError, ValueError) as exc:
            raise ServiceValidationError(
                f"Invalid binding mapping record {record_name!r}: {exc}"
            ) from exc

    def export_binding_drafts(
        self,
        project_root: str | Path,
        *,
        record_name: str,
        candidate_name: str,
        contract_name: str,
        output_path: str | Path,
    ) -> dict[str, Any]:
        """Export PENDING_APPROVAL ActionBinding draft JSON from a verified mapping record."""
        handle = self._open_handle(project_root)
        root = handle.root_path

        # 1. Load mapping & rebuild verified template using record.import_name
        record = self.load_mapping(root, record_name)
        expected = self._build_verified_template(
            root,
            candidate_name=candidate_name,
            import_name=record.import_name,
            contract_name=contract_name,
        )

        for field_name in (
            "schema_version",
            "candidate_id",
            "candidate_version",
            "transitions_sha256",
            "import_name",
            "import_content_sha256",
            "contract_id",
            "contract_sha256",
        ):
            if getattr(record, field_name) != expected[field_name]:
                raise ServiceApprovalError(
                    f"Mapping record field {field_name!r} does not match freshly verified artifacts."
                )

        # 2. Re-apply every M22.3 decision rule (hash is unsigned)
        validated_decisions, warnings = _validate_mapping_decisions(
            [d.to_dict() for d in record.decisions],
            expected,
        )

        bundle = self._contracts.load_import_bundle(root, record.import_name)
        drafts_by_id = {
            str(d.get("draft_id")): d
            for d in bundle.approved_payload_drafts
            if isinstance(d.get("draft_id"), str)
        }
        ops_by_id = {op["operation_id"]: op for op in expected["operations"]}

        bindings_map: dict[str, ActionBinding] = {}
        mapped_tids: list[str] = []
        unmapped_tids: list[str] = []

        for dec in sorted(validated_decisions, key=lambda d: d.transition_id):
            if dec.decision is MappingDecisionKind.UNMAPPED:
                unmapped_tids.append(dec.transition_id)
                continue

            assert dec.operation_id is not None
            op_info = ops_by_id[dec.operation_id]

            # Substitute {param} in path template with decision.path_params
            def _sub_path(
                match: re.Match[str],
                _pp: Any = dec.path_params,
                _tid: str = dec.transition_id,
            ) -> str:
                pname = match.group(1)
                if pname not in _pp:
                    raise ServiceValidationError(
                        f"Missing path parameter {pname!r} for transition {_tid!r}."
                    )
                return str(_pp[pname])

            resolved_path = _PATH_PARAM_BRACE_RE.sub(_sub_path, str(op_info["path"]))
            scrubbed_path = _VALID_MUSTACHE_RE.sub("var", resolved_path)
            if _SINGLE_BRACE_RE.search(scrubbed_path) or "{" in scrubbed_path or "}" in scrubbed_path:
                raise ServiceValidationError(
                    f"Unresolved brace remains in path template for transition {dec.transition_id!r}."
                )

            body_tpl: Any = None
            if dec.payload_draft_id is not None:
                raw_draft = drafts_by_id.get(dec.payload_draft_id)
                if raw_draft is None:
                    raise ServiceValidationError(
                        f"Approved payload draft {dec.payload_draft_id!r} not found in bundle."
                    )
                body_tpl = _convert_secret_body_placeholders(
                    json.loads(json.dumps(raw_draft.get("payload")))
                )

            headers_out: dict[str, str] = {}
            env_refs: dict[str, str] = {}
            for hk, hv in sorted(dec.headers.items()):
                if hk.lower() in _SENSITIVE_HEADER_KEYS:
                    def _env_to_var(
                        m: re.Match[str],
                        _ext: Any = dec.extract_vars,
                        _refs: dict[str, str] = env_refs,
                        _tid: str = dec.transition_id,
                    ) -> str:
                        var_name = m.group(1)
                        if var_name in _ext:
                            raise ServiceValidationError(
                                f"Env placeholder {var_name!r} conflicts with extract_vars "
                                f"in transition {_tid!r}."
                            )
                        _refs[var_name] = f"env:{var_name}"
                        return f"{{{{{var_name}}}}}"

                    headers_out[hk] = _ENV_MUSTACHE_RE.sub(_env_to_var, hv)
                else:
                    headers_out[hk] = hv

            bindings_map[dec.transition_id] = ActionBinding(
                transition_id=dec.transition_id,
                method=str(op_info["method"]),
                path_template=resolved_path,
                query_params=dict(dec.query_params),
                headers=headers_out,
                body_template=body_tpl,
                extract_vars=dict(dec.extract_vars),
                origin=BindingOrigin.USER_EXPLICIT,
                approval_status=BindingApprovalStatus.PENDING_APPROVAL,
                env_refs=env_refs,
            )
            mapped_tids.append(dec.transition_id)

        target = self._ensure_safe_output_path(root, output_path)
        payload = {
            "action_bindings": serialize_action_bindings(bindings_map),
            "initial_setup": None,
        }
        try:
            write_atomic_json_file(target, payload, overwrite=False)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return {
            "output_path": str(target),
            "record_name": record_name,
            "contract_id": record.contract_id,
            "contract_sha256": record.contract_sha256,
            "import_name": record.import_name,
            "import_content_sha256": record.import_content_sha256,
            "mapped_transition_ids": mapped_tids,
            "unmapped_transition_ids": unmapped_tids,
            "warnings": warnings,
            "approval_status": BindingApprovalStatus.PENDING_APPROVAL.value,
        }
