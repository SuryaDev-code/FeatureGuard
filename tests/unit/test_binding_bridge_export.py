"""Unit and cross-process tests for M22.4 export_binding_drafts."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import ProvenanceKind
from featureguard.services import (
    BindingBridgeService,
    ContractService,
    ServiceApprovalError,
    ServiceValidationError,
)
from featureguard.services.model_service import ModelReviewService
from featureguard.services.serialization import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_enrichment_result,
)
from featureguard.stateflow.compiler import ExecutionCompilationStatus, _compile_execution
from featureguard.stateflow.enrichment import (
    CandidateLifecycleState,
    StateModelEnrichmentResult,
)
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    ClaimSourceRef,
    ScenarioCategory,
    ScenarioStep,
    StateModel,
    StateTransition,
    TriBool,
    ValidatedScenario,
)

_SPEC_V1 = {
    "openapi": "3.0.3",
    "info": {"title": "Auth API", "version": "1.0.0"},
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
        }
    },
    "paths": {
        "/users/{user_id}/login": {
            "post": {
                "security": [{"bearerAuth": []}],
                "parameters": [
                    {"name": "user_id", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["email", "password"],
                                "properties": {
                                    "email": {"type": "string", "format": "email"},
                                    "password": {"type": "string"},
                                },
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "OK"}},
            }
        }
    },
}

_SPEC_V2 = {**_SPEC_V1, "info": {"title": "Auth API", "version": "2.0.0"}}


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _make_transitions() -> tuple[StateTransition, StateTransition]:
    c1 = ClaimSourceRef(requirement_id="REQ-001", claim_ref="c1", provenance=ProvenanceKind.EXPLICIT)
    c2 = ClaimSourceRef(requirement_id="REQ-002", claim_ref="c2", provenance=ProvenanceKind.EXPLICIT)
    return (
        StateTransition(transition_id="TR-LOGIN", name="login", entity_name="User", action_claim=c1),
        StateTransition(transition_id="TR-LOGOUT", name="logout", entity_name="User", action_claim=c2),
    )


def _seed_all(root: Path, base: Path, *, headers: dict[str, str] | None = None, extract_vars: dict[str, str] | None = None) -> tuple[BindingBridgeService, tuple[StateTransition, StateTransition]]:
    create_project(root, "M224Demo")
    oapi = base / "openapi.json"
    oapi.write_text(json.dumps(_SPEC_V1), encoding="utf-8")

    cs = ContractService()
    cs.save_contract(root, cs.inspect_file(oapi), name="auth_v1")
    cs.generate_and_save_drafts(root, "auth_v1", draft_set_name="auth_drafts")
    tmpl = cs.export_review_template(root, "auth_drafts")
    cs.record_review(
        root,
        "auth_v1",
        "auth_drafts",
        review_name="auth_rev",
        reviewer_id="alice",
        decisions=[{"draft_id": d["draft_id"], "decision": "approve"} for d in tmpl["decisions"]],
    )
    cs.import_approved_drafts(
        root,
        "auth_v1",
        "auth_drafts",
        review_name="auth_rev",
        importer_id="bob",
        import_name="auth_imp",
    )

    trs = _make_transitions()
    cand = StateModelEnrichmentResult(
        candidate_id="cand-auth",
        parent_candidate_id=None,
        candidate_version=1,
        lifecycle_state=CandidateLifecycleState.GENERATED,
        model=StateModel(
            model_id="mod-auth",
            spec_id="spec-auth",
            entities=(),
            transitions=trs,
            invariants=(),
        ),
        validation=None,
    )
    save_artifact(
        root,
        ArtifactCategory.MODELS,
        "cand_auth",
        serialize_enrichment_result(cand),
        schema_version=DOMAIN_SERIALIZATION_VERSION,
        overwrite=True,
    )

    bbs = BindingBridgeService()
    mt = bbs.export_mapping_template(
        root,
        candidate_name="cand_auth",
        import_name="auth_imp",
        contract_name="auth_v1",
        output_path=base / "map_tmpl.json",
    )
    op = mt["operations"][0]
    mt["decisions"][0].update(
        {
            "decision": "mapped",
            "operation_id": op["operation_id"],
            "payload_draft_id": op["valid_payload_draft_ids"][0],
            "path_params": {"user_id": "{{user_id}}"},
            "headers": headers if headers is not None else {"Authorization": "Bearer {{env:API_TOKEN}}"},
            "extract_vars": extract_vars or {},
        }
    )
    mt["decisions"][1]["decision"] = "unmapped"
    filled_path = base / "map_filled.json"
    filled_path.write_text(json.dumps(mt), encoding="utf-8")
    bbs.record_mapping(
        root,
        candidate_name="cand_auth",
        import_name="auth_imp",
        contract_name="auth_v1",
        filled_template_path=filled_path,
        reviewer_id="alice",
        record_name="map_rec",
        confirm=True,
    )
    return bbs, trs


def _export_subprocess(root: Path, out_path: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    code = (
        "import sys; from featureguard.services import BindingBridgeService; "
        "BindingBridgeService().export_binding_drafts("
        "sys.argv[1], record_name='map_rec', candidate_name='cand_auth', "
        "contract_name='auth_v1', output_path=sys.argv[2])"
    )
    return subprocess.run(
        [sys.executable, "-c", code, str(root), str(out_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class TestBindingBridgeExport(unittest.TestCase):
    def test_success_bearer_env_and_password_body_conversion_and_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            bbs, _trs = _seed_all(root, base)
            before = _snapshot_tree(root)

            out = base / "bindings_draft.json"
            summary = bbs.export_binding_drafts(
                root,
                record_name="map_rec",
                candidate_name="cand_auth",
                contract_name="auth_v1",
                output_path=out,
            )
            self.assertEqual(summary["approval_status"], "pending_approval")
            self.assertEqual(summary["mapped_transition_ids"], ["TR-LOGIN"])
            self.assertEqual(summary["unmapped_transition_ids"], ["TR-LOGOUT"])
            self.assertEqual(_snapshot_tree(root), before)

            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("action_bindings", data)
            b = data["action_bindings"]["bindings"]["TR-LOGIN"]
            self.assertEqual(b["method"], "POST")
            self.assertEqual(b["path_template"], "/users/{{user_id}}/login")
            self.assertEqual(b["approval_status"], "pending_approval")
            self.assertEqual(b["origin"], "user_explicit")
            self.assertEqual(b["headers"]["Authorization"], "Bearer {{API_TOKEN}}")
            self.assertEqual(b["env_refs"], {"API_TOKEN": "env:API_TOKEN"})
            self.assertEqual(b["body_template"]["password"], "{{env:PASSWORD}}")
            self.assertNotIn("TR-LOGOUT", data["action_bindings"]["bindings"])

    def test_determinism_across_two_processes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            _seed_all(root, base)
            o1 = base / "b1.json"
            o2 = base / "b2.json"
            r1 = _export_subprocess(root, o1)
            r2 = _export_subprocess(root, o2)
            self.assertEqual(r1.returncode, 0, msg=r1.stderr)
            self.assertEqual(r2.returncode, 0, msg=r2.stderr)
            self.assertEqual(o1.read_bytes(), o2.read_bytes())

    def test_import_and_compile_blocked_then_approved_compiles_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            bbs, trs = _seed_all(root, base)
            out = base / "draft.json"
            bbs.export_binding_drafts(
                root,
                record_name="map_rec",
                candidate_name="cand_auth",
                contract_name="auth_v1",
                output_path=out,
            )

            # Import via ModelReviewService into a temp project
            ms = ModelReviewService()
            ms.import_bindings_payload(
                root,
                json.loads(out.read_text(encoding="utf-8")),
                bindings_name="imported_drafts",
            )
            bindings, _setup = ms.load_bindings(root, "imported_drafts")

            scenario = ValidatedScenario(
                scenario_id="SC-1",
                steps=(
                    ScenarioStep(
                        step_index=0,
                        transition_id="TR-LOGIN",
                        precondition_eval=TriBool.TRUE,
                        authoritative=True,
                    ),
                ),
                category=ScenarioCategory.HAPPY_PATH,
                authoritative=True,
                priority=1,
            )
            tr_by_id = {t.transition_id: t for t in trs}

            # Unapproved draft blocks compilation
            art_blocked, _ = _compile_execution(scenario, tr_by_id, bindings, None, False)
            self.assertEqual(art_blocked.status, ExecutionCompilationStatus.BLOCKED_UNAPPROVED_BINDING)

            # Approving a test copy compiles cleanly with no placeholder errors
            orig_b = bindings["TR-LOGIN"]
            approved_b = ActionBinding(
                transition_id=orig_b.transition_id,
                method=orig_b.method,
                path_template=orig_b.path_template,
                query_params=orig_b.query_params,
                headers=orig_b.headers,
                body_template=orig_b.body_template,
                extract_vars=orig_b.extract_vars,
                origin=orig_b.origin,
                approval_status=BindingApprovalStatus.APPROVED,
                env_refs=orig_b.env_refs,
            )
            art_ok, _ = _compile_execution(scenario, tr_by_id, {"TR-LOGIN": approved_b}, None, False)
            self.assertNotIn("INVALID_STEP_PATH", [d.code for d in art_ok.diagnostics])

    def test_existing_output_file_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            bbs, _trs = _seed_all(root, base)
            out = base / "exists.json"
            out.write_text("{}", encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                bbs.export_binding_drafts(
                    root,
                    record_name="map_rec",
                    candidate_name="cand_auth",
                    contract_name="auth_v1",
                    output_path=out,
                )

    def test_forged_record_with_recomputed_hash_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            bbs, _trs = _seed_all(root, base)
            mp = root / "approvals" / "map_rec.json"
            env = json.loads(mp.read_text(encoding="utf-8"))
            raw = env["payload"] if "payload" in env else env
            raw["decisions"][0]["operation_id"] = "op-forged"
            body = {k: v for k, v in raw.items() if k != "content_sha256"}
            raw["content_sha256"] = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            mp.write_text(json.dumps(env), encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                bbs.export_binding_drafts(
                    root,
                    record_name="map_rec",
                    candidate_name="cand_auth",
                    contract_name="auth_v1",
                    output_path=base / "out.json",
                )

    def test_stale_contract_and_changed_candidate_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            bbs, trs = _seed_all(root, base)
            # Change candidate model
            cand2 = StateModelEnrichmentResult(
                candidate_id="cand-auth",
                parent_candidate_id=None,
                candidate_version=2,
                lifecycle_state=CandidateLifecycleState.GENERATED,
                model=StateModel(
                    model_id="mod-auth",
                    spec_id="spec-auth",
                    entities=(),
                    transitions=trs,
                    invariants=(),
                ),
                validation=None,
            )
            save_artifact(
                root,
                ArtifactCategory.MODELS,
                "cand_auth",
                serialize_enrichment_result(cand2),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=True,
            )
            with self.assertRaises(ServiceApprovalError):
                bbs.export_binding_drafts(
                    root,
                    record_name="map_rec",
                    candidate_name="cand_auth",
                    contract_name="auth_v1",
                    output_path=base / "out_cand.json",
                )

            # Stale contract
            cs = ContractService()
            v2 = base / "v2.json"
            v2.write_text(json.dumps(_SPEC_V2), encoding="utf-8")
            cs.save_contract(root, cs.inspect_file(v2), name="auth_v1", overwrite=True)
            with self.assertRaises(ServiceApprovalError):
                bbs.export_binding_drafts(
                    root,
                    record_name="map_rec",
                    candidate_name="cand_auth",
                    contract_name="auth_v1",
                    output_path=base / "out_stale.json",
                )

    def test_env_placeholder_conflicting_with_extract_vars_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            bbs, _trs = _seed_all(
                root,
                base,
                headers={"Authorization": "Bearer {{env:API_TOKEN}}"},
                extract_vars={"API_TOKEN": "$.token"},
            )
            with self.assertRaises(ServiceValidationError):
                bbs.export_binding_drafts(
                    root,
                    record_name="map_rec",
                    candidate_name="cand_auth",
                    contract_name="auth_v1",
                    output_path=base / "out_conflict.json",
                )


if __name__ == "__main__":
    unittest.main()
