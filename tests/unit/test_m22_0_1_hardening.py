"""Regression tests for M22.0.1 hardening fixes (TDD)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import unittest

from featureguard.contracts import (
    build_import_bundle,
    export_review_template,
    normalize_openapi_document,
    parse_openapi_document,
    synthesize_contract_drafts,
    validate_review_decisions,
)
from featureguard.requirements.models import ProvenanceKind
from featureguard.stateflow.compiler import ExecutionCompilationStatus, _compile_execution
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    InitialStateSetup,
    ScenarioCategory,
    ScenarioStep,
    SetupStepBinding,
    StateTransition,
    TriBool,
    ValidatedScenario,
)


def _make_single_transition_and_scenario() -> tuple[dict[str, StateTransition], ValidatedScenario]:
    claim = ClaimSourceRef(
        requirement_id="REQ-001",
        claim_ref="claim-1",
        provenance=ProvenanceKind.EXPLICIT,
    )
    t = StateTransition(
        transition_id="TR-LOGIN",
        name="login",
        entity_name="User",
        action_claim=claim,
    )
    step = ScenarioStep(
        step_index=0,
        transition_id="TR-LOGIN",
        precondition_eval=TriBool.TRUE,
        authoritative=True,
    )
    scenario = ValidatedScenario(
        scenario_id="SC-LOGIN",
        steps=(step,),
        category=ScenarioCategory.HAPPY_PATH,
        authoritative=True,
        priority=1,
    )
    return {"TR-LOGIN": t}, scenario


class TestM2201Hardening(unittest.TestCase):
    def test_fix1_sensitive_fields_emit_env_placeholders_and_import_succeeds(self) -> None:
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Auth API", "version": "1.0.0"},
            "paths": {
                "/login": {
                    "post": {
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["email", "password", "nested"],
                                        "properties": {
                                            "email": {"type": "string", "format": "email"},
                                            "password": {"type": "string", "minLength": 8},
                                            "nested": {
                                                "type": "object",
                                                "required": ["api_key"],
                                                "properties": {
                                                    "api_key": {"type": "string"},
                                                },
                                            },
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
        contract = normalize_openapi_document(parse_openapi_document(json.dumps(doc)))
        result = synthesize_contract_drafts(contract)
        drafts = result.to_dict()

        # Every generated payload draft must use placeholder for sensitive keys (at any depth)
        for pd in result.payload_drafts:
            payload = pd.payload
            if isinstance(payload, dict):
                if "password" in payload:
                    self.assertEqual(payload["password"], "${PASSWORD}")
                if isinstance(payload.get("nested"), dict) and "api_key" in payload["nested"]:
                    self.assertEqual(payload["nested"]["api_key"], "${API_KEY}")

        # Full approve + import must succeed without triggering _reject_plaintext_secrets
        tmpl = export_review_template("auth_drafts", drafts)
        decisions = [{"draft_id": d["draft_id"], "decision": "approve"} for d in tmpl["decisions"]]
        ts = datetime(2026, 12, 27, 11, 0, 0, tzinfo=timezone.utc)
        review = validate_review_decisions(
            "auth_drafts",
            drafts,
            contract_id=contract.contract_id,
            contract_sha256=contract.content_sha256(),
            reviewer_id="alice",
            decisions=decisions,
            reviewed_at=ts,
        )
        bundle = build_import_bundle(
            contract_id=contract.contract_id,
            contract_sha256=contract.content_sha256(),
            draft_set_name="auth_drafts",
            draft_set_payload=drafts,
            review=review,
            importer_id="bob",
            imported_at=ts,
        )
        self.assertGreater(len(bundle.approved_payload_drafts), 0)

    def test_fix2_all_rejected_keeps_zero_binding_templates(self) -> None:
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Books API", "version": "1.0.0"},
            "paths": {
                "/books": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["title"],
                                        "properties": {"title": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "Created"}},
                    }
                }
            },
        }
        contract = normalize_openapi_document(parse_openapi_document(json.dumps(doc)))
        drafts = synthesize_contract_drafts(contract).to_dict()
        self.assertGreater(len(drafts["binding_templates"]), 0)

        tmpl = export_review_template("books_drafts", drafts)
        decisions = [{"draft_id": d["draft_id"], "decision": "reject"} for d in tmpl["decisions"]]
        ts = datetime(2026, 12, 27, 11, 0, 0, tzinfo=timezone.utc)
        review = validate_review_decisions(
            "books_drafts",
            drafts,
            contract_id=contract.contract_id,
            contract_sha256=contract.content_sha256(),
            reviewer_id="alice",
            decisions=decisions,
            reviewed_at=ts,
        )
        bundle = build_import_bundle(
            contract_id=contract.contract_id,
            contract_sha256=contract.content_sha256(),
            draft_set_name="books_drafts",
            draft_set_payload=drafts,
            review=review,
            importer_id="bob",
            imported_at=ts,
        )
        self.assertEqual(bundle.binding_templates, ())

    def test_fix3_placeholder_paths_block_compilation(self) -> None:
        tr_by_id, scenario = _make_single_transition_and_scenario()

        # /TODO/ in approved binding path blocks
        todo_binding = ActionBinding(
            transition_id="TR-LOGIN",
            method="POST",
            path_template="/TODO/TR-LOGIN",
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        art_todo, _ = _compile_execution(scenario, tr_by_id, {"TR-LOGIN": todo_binding}, None, False)
        self.assertEqual(art_todo.status, ExecutionCompilationStatus.INVALID_INPUT)

        # Single-brace {id} in approved binding path blocks
        brace_binding = ActionBinding(
            transition_id="TR-LOGIN",
            method="POST",
            path_template="/users/{id}/login",
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        art_brace, _ = _compile_execution(scenario, tr_by_id, {"TR-LOGIN": brace_binding}, None, False)
        self.assertEqual(art_brace.status, ExecutionCompilationStatus.INVALID_INPUT)

        # Single-brace in query param value blocks
        query_binding = ActionBinding(
            transition_id="TR-LOGIN",
            method="POST",
            path_template="/login",
            query_params={"user": "{uid}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        art_query, _ = _compile_execution(scenario, tr_by_id, {"TR-LOGIN": query_binding}, None, False)
        self.assertEqual(art_query.status, ExecutionCompilationStatus.INVALID_INPUT)

        # /TODO/ in state_observe_step blocks
        obs_binding = ActionBinding(
            transition_id="TR-LOGIN",
            method="POST",
            path_template="/login",
            state_observe_step=SetupStepBinding(
                setup_step_id="obs1",
                method="GET",
                path="/TODO/observe",
            ),
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        art_obs, _ = _compile_execution(scenario, tr_by_id, {"TR-LOGIN": obs_binding}, None, False)
        self.assertEqual(art_obs.status, ExecutionCompilationStatus.INVALID_INPUT)

        # /TODO/ or {item_id} in initial_setup.observe_steps blocks
        good_binding = ActionBinding(
            transition_id="TR-LOGIN",
            method="POST",
            path_template="/users/{{env:USER_ID}}/login",
            query_params={"api": "{{env:API_VERSION}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"API_VERSION": "env:API_VERSION", "USER_ID": "env:USER_ID"},
            non_secret_env_refs=("API_VERSION", "USER_ID"),
        )
        bad_setup = InitialStateSetup(
            setup_id="setup-1",
            observe_steps=(
                SetupStepBinding(setup_step_id="obs-init", method="GET", path="/items/{item_id}"),
            ),
        )
        art_init_obs, _ = _compile_execution(
            scenario, tr_by_id, {"TR-LOGIN": good_binding}, bad_setup, True
        )
        self.assertEqual(art_init_obs.status, ExecutionCompilationStatus.INVALID_INPUT)

        # Valid {{env:NAME}} path & query keep working
        art_ok, _ = _compile_execution(scenario, tr_by_id, {"TR-LOGIN": good_binding}, None, False)
        self.assertEqual(art_ok.status, ExecutionCompilationStatus.READY)


if __name__ == "__main__":
    unittest.main()
