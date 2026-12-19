"""Unit and integration tests for M9.6B compiler, binding, orchestrator, and service secret integration."""

from collections.abc import Iterator, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import httpx

from featureguard.models import TestSequence, TestStep
from featureguard.oracle.models import ImplementationStatus
from featureguard.orchestrator import OrchestrationRequest, WorkflowStatus, run_verification_workflow
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.runner import SecretResolver, run_sequence
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    ExecutionCompilationStatus,
    ExpectedStatusSpec,
    ScenarioCategory,
    ScenarioStep,
    StateEntity,
    StateModel,
    StateTransition,
    StateVariable,
    StateVarType,
    TriBool,
    ValidatedScenario,
    compile_scenario,
    compile_scenarios,
    validate_state_model,
)
from featureguard.stateflow.enrichment import (
    CandidateLifecycleState,
    ElementSupportAssessment,
    SemanticSupportStatus,
    StateModelEnrichmentResult,
)
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    ModelReviewService,
    ReportService,
    VerificationService,
    deserialize_action_bindings,
    serialize_action_bindings,
    serialize_enrichment_result,
    serialize_spec,
)


def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _spec_and_model() -> tuple[ExpectedBehaviourSpec, StateModel, ValidatedScenario]:
    text = "An authenticated client can create an order."
    span = _span(text)
    spec = ExpectedBehaviourSpec(
        spec_id="SPEC-M96B",
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="Create order",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("create an order", ProvenanceKind.EXPLICIT, span),
                expected_outcomes=(ProvenancedClaim("order created", ProvenanceKind.EXPLICIT, span),),
                constraints=(),
                invariants=(),
                source_span=span,
                status=RequirementStatus.CLEAR,
            ),
        ),
    )
    cref = ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT)
    model = StateModel(
        model_id="MOD-M96B",
        spec_id="SPEC-M96B",
        entities=(StateEntity("ENT-ORDER", "Order", (cref,)),),
        variables=(StateVariable("var_created", "Order", "created", StateVarType.BOOLEAN, (cref,)),),
        transitions=(
            StateTransition(
                transition_id="TR-CREATE",
                name="Create Order",
                entity_name="Order",
                action_claim=cref,
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, cref),
                expected_statuses=(ExpectedStatusSpec(201, ClaimSourceRef("REQ-001", "expected_outcomes[0]", ProvenanceKind.EXPLICIT)),),
            ),
        ),
    )
    scenario = ValidatedScenario(
        scenario_id="SC-001",
        steps=(ScenarioStep(0, "TR-CREATE", TriBool.TRUE, (), True),),
        category=ScenarioCategory.HAPPY_PATH,
        authoritative=True,
        priority=1,
        covered_transition_ids=("TR-CREATE",),
    )
    return spec, model, scenario


class _NoEnvAccess(Mapping[str, str]):
    def __getitem__(self, key: str) -> str:
        raise AssertionError("Environment must not be accessed during compilation.")

    def __iter__(self) -> Iterator[str]:
        raise AssertionError("Environment must not be iterated during compilation.")

    def __len__(self) -> int:
        raise AssertionError("Environment size must not be inspected during compilation.")


class _TrackingEnviron(Mapping[str, str]):
    def __init__(self, data: dict[str, str]) -> None:
        self._data = dict(data)
        self.accessed: list[str] = []

    def __getitem__(self, key: str) -> str:
        self.accessed.append(key)
        return self._data[key]

    def get(self, key: str, default: str | None = None) -> str | None:  # type: ignore[override]
        self.accessed.append(key)
        return self._data.get(key, default)

    def __iter__(self) -> Iterator[str]:
        raise AssertionError("SecretResolver must not iterate over environ.")

    def __len__(self) -> int:
        raise AssertionError("SecretResolver must not inspect environ length.")


class TestCompilerAndBindingEnvRefs(unittest.TestCase):
    """Tests for M9.6B compiler static env_refs validation and ActionBinding serialization."""

    def test_direct_and_logical_env_refs_compile_without_env_access(self) -> None:
        spec, model, scenario = _spec_and_model()
        binding = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders?mode={{env:FG_MODE}}",
            headers={"Authorization": "Bearer {{api_token}}"},
            body_template={"token_copy": "{{api_token}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"api_token": "env:FG_API_TOKEN"},
            non_secret_env_refs=("env:FG_MODE",),
        )
        with patch.object(os, "environ", _NoEnvAccess()):
            res = compile_scenario(scenario, model, spec, {"TR-CREATE": binding})

        self.assertEqual(res.execution.status, ExecutionCompilationStatus.READY)
        assert res.execution.sequence is not None
        seq = res.execution.sequence
        self.assertEqual(seq.steps[0].headers["Authorization"], "Bearer {{api_token}}")
        self.assertIn("{{env:FG_MODE}}", seq.steps[0].path)
        self.assertEqual(set(res.execution.required_env_refs.keys()), {"api_token", "env:FG_MODE"})
        self.assertTrue(res.execution.required_env_refs["api_token"].is_secret)
        self.assertFalse(res.execution.required_env_refs["env:FG_MODE"].is_secret)

    def test_malformed_missing_ambiguous_and_conflicting_env_refs(self) -> None:
        spec, model, scenario = _spec_and_model()

        # 1. Malformed direct placeholder {{env:123-BAD}}
        bad_direct = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{env:123-BAD}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        res_bad = compile_scenario(scenario, model, spec, {"TR-CREATE": bad_direct})
        self.assertEqual(res_bad.execution.status, ExecutionCompilationStatus.INVALID_INPUT)
        self.assertTrue(any(d.code == "INVALID_ENV_REFERENCE" for d in res_bad.execution.diagnostics))

        # 2. Undeclared logical placeholder
        undeclared = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{unknown_tok}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        res_undef = compile_scenario(scenario, model, spec, {"TR-CREATE": undeclared})
        self.assertEqual(res_undef.execution.status, ExecutionCompilationStatus.BLOCKED_UNRESOLVED_VARIABLE)

        # 3. Ambiguous placeholder: both extracted and declared in env_refs
        ambiguous = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{tok}}"},
            extract_vars={"tok": "$.token"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"tok": "env:FG_TOK"},
        )
        sc_two = ValidatedScenario(
            scenario_id="SC-TWO",
            steps=(ScenarioStep(0, "TR-CREATE", TriBool.TRUE, (), True), ScenarioStep(1, "TR-CREATE", TriBool.TRUE, (), True)),
            category=ScenarioCategory.REPEATED_ACTION,
            authoritative=True,
            priority=1,
            covered_transition_ids=("TR-CREATE",),
        )
        res_amb = compile_scenario(sc_two, model, spec, {"TR-CREATE": ambiguous})
        self.assertEqual(res_amb.execution.status, ExecutionCompilationStatus.INVALID_INPUT)
        self.assertTrue(any(d.code == "AMBIGUOUS_PLACEHOLDER_DECLARATION" for d in res_amb.execution.diagnostics))

        # 4. Conflicting env_refs across scenarios
        b2 = ActionBinding(
            transition_id="TR-CREATE-2",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{tok}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"tok": "env:TOK_B"},
        )
        b1 = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{tok}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"tok": "env:TOK_A"},
        )
        cref = ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT)
        m2 = StateModel(
            model_id="MOD-CONFLICT",
            spec_id="SPEC-M96B",
            entities=model.entities,
            variables=model.variables,
            transitions=(
                model.transitions[0],
                StateTransition(
                    transition_id="TR-CREATE-2",
                    name="Create 2",
                    entity_name="Order",
                    action_claim=cref,
                    lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, cref),
                    expected_statuses=(ExpectedStatusSpec(201, ClaimSourceRef("REQ-001", "expected_outcomes[0]", ProvenanceKind.EXPLICIT)),),
                ),
            ),
        )
        sc1 = ValidatedScenario("SC-1", (ScenarioStep(0, "TR-CREATE", TriBool.TRUE, (), True),), ScenarioCategory.HAPPY_PATH, True, 1, ("TR-CREATE",))
        sc2 = ValidatedScenario("SC-2", (ScenarioStep(0, "TR-CREATE-2", TriBool.TRUE, (), True),), ScenarioCategory.HAPPY_PATH, True, 1, ("TR-CREATE-2",))
        bundle = compile_scenarios([sc1, sc2], m2, spec, {"TR-CREATE": b1, "TR-CREATE-2": b2})
        self.assertFalse(bundle.is_valid)
        self.assertTrue(any(d.code == "CONFLICTING_ENV_REFERENCE" for d in bundle.diagnostics))

    def test_binding_serialization_backward_compatible(self) -> None:
        legacy_payload = {
            "schema_version": DOMAIN_SERIALIZATION_VERSION,
            "bindings": {
                "TR-CREATE": {
                    "transition_id": "TR-CREATE",
                    "method": "POST",
                    "path_template": "/orders",
                    "headers": {},
                    "origin": "user_explicit",
                    "approval_status": "approved",
                }
            },
        }
        loaded_legacy = deserialize_action_bindings(legacy_payload)
        self.assertEqual(dict(loaded_legacy["TR-CREATE"].env_refs), {})
        self.assertEqual(loaded_legacy["TR-CREATE"].non_secret_env_refs, ())

        b_new = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{api_token}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"api_token": "env:FG_TOKEN"},
            non_secret_env_refs=("api_token",),
        )
        raw = serialize_action_bindings({"TR-CREATE": b_new})
        round_tripped = deserialize_action_bindings(raw)
        self.assertEqual(dict(round_tripped["TR-CREATE"].env_refs), {"api_token": "env:FG_TOKEN"})
        self.assertEqual(round_tripped["TR-CREATE"].non_secret_env_refs, ("api_token",))


class TestOrchestratorAndServiceSecrets(unittest.TestCase):
    """Tests for M9.6B execution-boundary secret resolution, precedence, isolation, and redaction."""

    def test_end_to_end_orchestration_and_service_with_secret_redaction(self) -> None:
        secret_tok = "orch-secret-token-999"
        received_auth: list[str] = []

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                content_length = int(self.headers.get("Content-Length", "0") or "0")
                if content_length > 0:
                    self.rfile.read(content_length)
                received_auth.append(self.headers.get("Authorization", ""))
                body = json.dumps({"id": "ord-1", "echo": secret_tok}).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            spec, model, _ = _spec_and_model()
            candidate = StateModelEnrichmentResult(
                candidate_id="CAND-1",
                parent_candidate_id=None,
                candidate_version=1,
                lifecycle_state=CandidateLifecycleState.AWAITING_REVIEW,
                model=model,
                validation=validate_state_model(model, spec=spec),
                element_assessments=(
                    ElementSupportAssessment(
                        element_kind="entity",
                        element_id="ENT-ORDER",
                        source_claims=(ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT),),
                        semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                        support_explanation="Confirmed.",
                    ),
                    ElementSupportAssessment(
                        element_kind="variable",
                        element_id="var_created",
                        source_claims=(ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT),),
                        semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                        support_explanation="Confirmed.",
                    ),
                    ElementSupportAssessment(
                        element_kind="transition",
                        element_id="TR-CREATE",
                        source_claims=(ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT),),
                        semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                        support_explanation="Confirmed.",
                    ),
                    ElementSupportAssessment(
                        element_kind="lifecycle_effect",
                        element_id="TR-CREATE:lifecycle",
                        source_claims=(ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT),),
                        semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                        support_explanation="Confirmed.",
                    ),
                    ElementSupportAssessment(
                        element_kind="expected_status",
                        element_id="TR-CREATE:status:201",
                        source_claims=(ClaimSourceRef("REQ-001", "expected_outcomes[0]", ProvenanceKind.EXPLICIT),),
                        semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                        support_explanation="Confirmed.",
                    ),
                ),
            )
            with tempfile.TemporaryDirectory() as tmp:
                proj = Path(tmp) / "fg_proj"
                create_project(proj, "SecVerifyDemo")
                save_artifact(
                    proj,
                    ArtifactCategory.REQUIREMENTS,
                    "spec",
                    serialize_spec(spec),
                    schema_version=DOMAIN_SERIALIZATION_VERSION,
                )
                save_artifact(
                    proj,
                    ArtifactCategory.MODELS,
                    "candidate_model",
                    serialize_enrichment_result(candidate),
                    schema_version=DOMAIN_SERIALIZATION_VERSION,
                )
                msvc = ModelReviewService()
                msvc.approve_candidate(
                    proj,
                    "candidate_model",
                    spec_name="spec",
                    approval_name="approval",
                    approved=True,
                    reviewer_id="rev-1",
                )
                binding = ActionBinding(
                    transition_id="TR-CREATE",
                    method="POST",
                    path_template="/orders?q={{env:FG_DIRECT}}",
                    headers={"Authorization": "Bearer {{api_token}}"},
                    body_template={"copy": "{{api_token}}"},
                    origin=BindingOrigin.USER_EXPLICIT,
                    approval_status=BindingApprovalStatus.APPROVED,
                )
                msvc.import_bindings_payload(
                    proj,
                    {"action_bindings": serialize_action_bindings({"TR-CREATE": binding})},
                    bindings_name="bindings",
                )

                env = _TrackingEnviron(
                    {
                        "EXEC_TOKEN": secret_tok,
                        "FG_DIRECT": secret_tok,
                        "GLOBAL_SHOULD_BE_OVERRIDDEN": "wrong-global-val",
                        "UNUSED_MUST_NOT_BE_READ": "unused-val",
                    }
                )
                vsvc = VerificationService()
                record = vsvc.run_verification(
                    proj,
                    target_base_url=f"http://127.0.0.1:{port}",
                    env_refs={"api_token": "env:EXEC_TOKEN", "unused_ref": "env:UNUSED_MUST_NOT_BE_READ"},
                    secret_environ=env,
                    run_name="run_sec_01",
                )
                self.assertEqual(record.status, WorkflowStatus.COMPLETED)
                assert record.verification_report is not None
                self.assertEqual(
                    record.verification_report.requirement_results[0].implementation_status,
                    ImplementationStatus.IMPLEMENTED,
                )
                self.assertEqual(received_auth, [f"Bearer {secret_tok}"])
                # Unused declared ref is never resolved.
                self.assertNotIn("UNUSED_MUST_NOT_BE_READ", env.accessed)
                self.assertNotIn("GLOBAL_SHOULD_BE_OVERRIDDEN", env.accessed)

                rep_svc = ReportService()
                json_path = rep_svc.export_run_json(proj, "run_sec_01")
                md_path, md_text = rep_svc.export_run_markdown(proj, "run_sec_01")
                self.assertNotIn(secret_tok, json_path.read_text(encoding="utf-8"))
                self.assertNotIn(secret_tok, md_path.read_text(encoding="utf-8"))
                self.assertNotIn(secret_tok, md_text)
        finally:
            server.shutdown()
            server.server_close()
            server.server_close()

    def test_missing_or_empty_env_prevents_http_execution(self) -> None:
        spec, model, _ = _spec_and_model()
        binding = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{env:NEEDED_TOK}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        for env_map, expected_word in (({}, "NEEDED_TOK"), ({"NEEDED_TOK": ""}, "empty")):
            with self.subTest(env_map=env_map):
                req = OrchestrationRequest(
                    spec=spec,
                    state_model=model,
                    action_bindings={"TR-CREATE": binding},
                    target_base_url="http://127.0.0.1:59999",
                    secret_environ=env_map,
                )
                res = run_verification_workflow(req)
                self.assertEqual(res.status, WorkflowStatus.FAILED)
                self.assertTrue(any(d.code == "SECRET_RESOLUTION_FAILED" for d in res.diagnostics))
                self.assertIn(expected_word, res.diagnostics[-1].message)

    def test_short_secret_in_freeform_exception_is_suppressed(self) -> None:
        resolver = SecretResolver(environ={"PIN": "ab"})
        runtime_secrets = resolver.resolve({"pin": "env:PIN"})

        def failing_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection failed with pin ab in text", request=request)

        seq = TestSequence(
            sequence_id="SEQ-SUPPRESS",
            name="ShortSuppress",
            steps=(TestStep("S1", "GET", "/items", headers={"X-Pin": "{{pin}}"}),),
        )
        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=httpx.MockTransport(failing_handler),
            runtime_secrets=runtime_secrets,
        )
        self.assertTrue(trace.aborted)
        assert trace.abort_reason is not None
        self.assertNotIn("ab", trace.abort_reason)
        self.assertIn("diagnostic suppressed", trace.abort_reason)


class TestM96BIntegrationSecurityAudit(unittest.TestCase):
    """Adversarial M9.6B audit tests for compiler, precedence, classification, and isolation."""

    def test_adversarial_placeholders_nested_braces_whitespace_and_duplicates(self) -> None:
        spec, model, scenario = _spec_and_model()

        # 1. Nested braces {{{env:VAR}}} and internal colon whitespace {{env: VAR}} fail safely
        for bad_tpl in ("Bearer {{{env:FG_TOK}}}", "Bearer {{env: FG_TOK}}"):
            with self.subTest(bad_tpl=bad_tpl):
                b = ActionBinding(
                    transition_id="TR-CREATE",
                    method="POST",
                    path_template="/orders",
                    headers={"Authorization": bad_tpl},
                    origin=BindingOrigin.USER_EXPLICIT,
                    approval_status=BindingApprovalStatus.APPROVED,
                )
                res = compile_scenario(scenario, model, spec, {"TR-CREATE": b})
                self.assertEqual(res.execution.status, ExecutionCompilationStatus.INVALID_INPUT)
                self.assertTrue(any(d.code == "INVALID_ENV_REFERENCE" for d in res.execution.diagnostics))

        # 2. Valid whitespace {{ env:FG_TOK }} and repeated identical placeholder are deterministic
        b_ok = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders?a={{env:FG_TOK}}&b={{env:FG_TOK}}",
            headers={"Authorization": "Bearer {{ env:FG_TOK }}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
        )
        res_ok = compile_scenario(scenario, model, spec, {"TR-CREATE": b_ok})
        self.assertEqual(res_ok.execution.status, ExecutionCompilationStatus.READY)
        self.assertEqual(list(res_ok.execution.required_env_refs.keys()), ["env:FG_TOK"])

    def test_non_secret_cannot_downgrade_secret_declaration(self) -> None:
        spec, model, scenario = _spec_and_model()
        # Execution-level declares 'tok' as SECRET; binding tries to mark 'tok' non-secret.
        b_downgrade = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{tok}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"tok": "env:FG_TOK"},
            non_secret_env_refs=("tok",),
        )
        bundle = compile_scenarios(
            [scenario],
            model,
            spec,
            {"TR-CREATE": b_downgrade},
            env_refs={"tok": "env:FG_TOK"},
        )
        self.assertTrue(bundle.is_valid)
        self.assertTrue(bundle.required_env_refs["tok"].is_secret)

    def test_precedence_and_pending_approval_enforced(self) -> None:
        spec, model, scenario = _spec_and_model()
        # Pending approval with valid env_refs is still blocked.
        b_pending = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{tok}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.PENDING_APPROVAL,
            env_refs={"tok": "env:BINDING_TOK"},
        )
        res_pending = compile_scenario(
            scenario, model, spec, {"TR-CREATE": b_pending}, env_refs={"tok": "env:EXEC_TOK"}
        )
        self.assertEqual(res_pending.execution.status, ExecutionCompilationStatus.BLOCKED_UNAPPROVED_BINDING)

        # Approved binding overrides execution-level env_refs.
        b_approved = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders",
            headers={"Authorization": "Bearer {{tok}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"tok": "env:BINDING_TOK"},
        )
        res_approved = compile_scenario(
            scenario, model, spec, {"TR-CREATE": b_approved}, env_refs={"tok": "env:EXEC_TOK"}
        )
        self.assertEqual(res_approved.execution.status, ExecutionCompilationStatus.READY)
        self.assertEqual(res_approved.execution.required_env_refs["tok"].raw_ref, "env:BINDING_TOK")

    def test_concurrent_runs_have_isolated_secret_state(self) -> None:
        received_tokens: list[str] = []

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                received_tokens.append(self.headers.get("Authorization", ""))
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            spec, model, _ = _spec_and_model()
            binding = ActionBinding(
                transition_id="TR-CREATE",
                method="POST",
                path_template="/orders",
                headers={"Authorization": "Bearer {{env:RUN_TOK}}"},
                origin=BindingOrigin.USER_EXPLICIT,
                approval_status=BindingApprovalStatus.APPROVED,
            )

            def _run(secret_val: str) -> WorkflowStatus:
                req = OrchestrationRequest(
                    spec=spec,
                    state_model=model,
                    action_bindings={"TR-CREATE": binding},
                    target_base_url=f"http://127.0.0.1:{port}",
                    secret_environ={"RUN_TOK": secret_val},
                )
                return run_verification_workflow(req).status

            results: list[WorkflowStatus] = []
            t1 = threading.Thread(target=lambda: results.append(_run("tok-alpha-111")))
            t2 = threading.Thread(target=lambda: results.append(_run("tok-beta-222")))
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

            self.assertEqual(results, [WorkflowStatus.COMPLETED, WorkflowStatus.COMPLETED])
            self.assertEqual(sorted(received_tokens), ["Bearer tok-alpha-111", "Bearer tok-beta-222"])
        finally:
            server.shutdown()
            server.server_close()
            server.server_close()
