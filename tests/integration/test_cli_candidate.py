"""End-to-end integration tests for M9.6C candidate CLI and 4-level secret precedence."""

from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest

from featureguard.cli import ExitCode, main
from featureguard.oracle.models import ImplementationStatus
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    ModelReviewService,
    VerificationService,
    serialize_action_bindings,
    serialize_enrichment_result,
    serialize_spec,
)
from featureguard.stateflow import (
    ActionBinding,
    BindingApprovalStatus,
    BindingOrigin,
    ClaimSourceRef,
    EntityLifecycleEffect,
    EntityLifecycleOp,
    ExpectedStatusSpec,
    StateEntity,
    StateModel,
    StateTransition,
    StateVariable,
    StateVarType,
    validate_state_model,
)
from featureguard.stateflow.enrichment import (
    CandidateLifecycleState,
    ElementSupportAssessment,
    SemanticSupportStatus,
    StateModelEnrichmentResult,
)


def _spec_and_candidate() -> tuple[ExpectedBehaviourSpec, StateModelEnrichmentResult]:
    text = "An authenticated client can create an order."
    span = SourceSpan(0, len(text), 1, 1, text)
    spec = ExpectedBehaviourSpec(
        spec_id="SPEC-CLI-CAND",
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
        model_id="MOD-CLI-CAND",
        spec_id="SPEC-CLI-CAND",
        entities=(StateEntity("ENT-ORDER", "Order", (cref,)),),
        variables=(StateVariable("var_created", "Order", "created", StateVarType.BOOLEAN, (cref,)),),
        transitions=(
            StateTransition(
                transition_id="TR-CREATE",
                name="Create Order",
                entity_name="Order",
                action_claim=cref,
                lifecycle_effect=EntityLifecycleEffect("Order", EntityLifecycleOp.CREATE, cref),
                expected_statuses=(
                    ExpectedStatusSpec(
                        201, ClaimSourceRef("REQ-001", "expected_outcomes[0]", ProvenanceKind.EXPLICIT)
                    ),
                ),
            ),
        ),
    )
    candidate = StateModelEnrichmentResult(
        candidate_id="CAND-CLI",
        parent_candidate_id=None,
        candidate_version=1,
        lifecycle_state=CandidateLifecycleState.AWAITING_REVIEW,
        model=model,
        validation=validate_state_model(model, spec=spec),
        element_assessments=(
            ElementSupportAssessment(
                element_kind="entity",
                element_id="ENT-ORDER",
                source_claims=(cref,),
                semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                support_explanation="ok",
            ),
            ElementSupportAssessment(
                element_kind="variable",
                element_id="var_created",
                source_claims=(cref,),
                semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                support_explanation="ok",
            ),
            ElementSupportAssessment(
                element_kind="transition",
                element_id="TR-CREATE",
                source_claims=(cref,),
                semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                support_explanation="ok",
            ),
            ElementSupportAssessment(
                element_kind="lifecycle_effect",
                element_id="TR-CREATE:lifecycle",
                source_claims=(cref,),
                semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                support_explanation="ok",
            ),
            ElementSupportAssessment(
                element_kind="expected_status",
                element_id="TR-CREATE:status:201",
                source_claims=(ClaimSourceRef("REQ-001", "expected_outcomes[0]", ProvenanceKind.EXPLICIT),),
                semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                support_explanation="ok",
            ),
        ),
    )
    return spec, candidate


class TestCLICandidateAndVerification(unittest.TestCase):
    """CLI integration tests for `featureguard candidate` and `verify --candidate-config`."""

    def test_candidate_cli_workflow_json_and_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "fg_cand_cli"
            create_project(proj, "CandCLIDemo")
            spec, _ = _spec_and_candidate()
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                "student_spec",
                serialize_spec(spec),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            out = io.StringIO()
            code = main(
                [
                    "--json",
                    "--project-path",
                    str(proj),
                    "candidate",
                    "create",
                    "student_complete",
                    "--target",
                    "http://127.0.0.1:8001",
                    "--spec",
                    "student_spec",
                    "--env",
                    "api_tok=env:STUDENT_COMPLETE_TOKEN",
                ],
                stdout=out,
                stderr=io.StringIO(),
            )
            self.assertEqual(code, int(ExitCode.OK))
            created = json.loads(out.getvalue())
            self.assertEqual(created["candidate_name"], "student_complete")
            self.assertEqual(created["env_refs"], {"api_tok": "env:STUDENT_COMPLETE_TOKEN"})

            out_list = io.StringIO()
            self.assertEqual(
                main(["--json", "--project-path", str(proj), "candidate", "list"], stdout=out_list, stderr=io.StringIO()),
                int(ExitCode.OK),
            )
            self.assertEqual(json.loads(out_list.getvalue())["count"], 1)

            out_show = io.StringIO()
            self.assertEqual(
                main(["--json", "--project-path", str(proj), "candidate", "show", "student_complete"], stdout=out_show, stderr=io.StringIO()),
                int(ExitCode.OK),
            )
            self.assertEqual(json.loads(out_show.getvalue())["spec_name"], "student_spec")

            out_set = io.StringIO()
            self.assertEqual(
                main(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "candidate",
                        "set-env",
                        "student_complete",
                        "--env",
                        "mode=env:FG_MODE",
                        "--non-secret",
                    ],
                    stdout=out_set,
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )
            self.assertEqual(json.loads(out_set.getvalue())["non_secret_env_refs"], ["mode"])

            out_val = io.StringIO()
            self.assertEqual(
                main(["--json", "--project-path", str(proj), "candidate", "validate", "student_complete"], stdout=out_val, stderr=io.StringIO()),
                int(ExitCode.OK),
            )
            self.assertTrue(json.loads(out_val.getvalue())["is_valid"])

            export_path = Path(tmp) / "cand_export.json"
            self.assertEqual(
                main(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "candidate",
                        "export",
                        "student_complete",
                        "--out",
                        str(export_path),
                    ],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )
            self.assertEqual(
                main(
                    [
                        "--json",
                        "--project-path",
                        str(proj),
                        "candidate",
                        "import",
                        "--file",
                        str(export_path),
                        "--name",
                        "student_copy",
                    ],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                int(ExitCode.OK),
            )

    def test_verify_with_candidate_config_selects_target_and_resolves_secrets(self) -> None:
        secret_val = "cand-secret-xyz-777"
        seen_auth: list[str] = []

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                seen_auth.append(self.headers.get("Authorization", ""))
                body = json.dumps({"id": "ord-1", "echo": secret_val}).encode("utf-8")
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
            spec, candidate = _spec_and_candidate()
            binding = ActionBinding(
                transition_id="TR-CREATE",
                method="POST",
                path_template="/orders",
                headers={"Authorization": "Bearer {{cand_tok}}"},
                origin=BindingOrigin.USER_EXPLICIT,
                approval_status=BindingApprovalStatus.APPROVED,
            )

            with tempfile.TemporaryDirectory() as tmp:
                proj = Path(tmp) / "fg_cand_ver"
                create_project(proj, "CandVerifyDemo")
                save_artifact(
                    proj,
                    ArtifactCategory.REQUIREMENTS,
                    "cand_spec",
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
                    spec_name="cand_spec",
                    approval_name="approval",
                    approved=True,
                    reviewer_id="rev-1",
                )
                msvc.import_bindings_payload(
                    proj,
                    {"action_bindings": serialize_action_bindings({"TR-CREATE": binding})},
                    bindings_name="bindings",
                )

                main(
                    [
                        "--project-path",
                        str(proj),
                        "candidate",
                        "create",
                        "app_alpha",
                        "--target",
                        f"http://127.0.0.1:{port}",
                        "--spec",
                        "cand_spec",
                        "--env",
                        "cand_tok=env:ALPHA_TOK",
                    ],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                )

                vsvc = VerificationService()
                record = vsvc.run_verification(
                    proj,
                    candidate_config_name="app_alpha",
                    secret_environ={"ALPHA_TOK": secret_val},
                    run_name="run_alpha",
                )
                self.assertEqual(record.candidate_config_name, "app_alpha")
                self.assertIsNotNone(record.candidate_config_fingerprint)
                assert record.verification_report is not None
                self.assertEqual(
                    record.verification_report.requirement_results[0].implementation_status,
                    ImplementationStatus.IMPLEMENTED,
                )
                self.assertEqual(seen_auth, [f"Bearer {secret_val}"])
                self.assertNotIn(secret_val, (proj / "runs" / "run_alpha.json").read_text(encoding="utf-8"))

                # Exercise CLI `verify --candidate-config` (live target from CandidateConfig),
                # `link-spec`, `unset-env`, and `validate --check-env`.
                from unittest.mock import patch

                out_cli_ver = io.StringIO()
                with patch.dict(os.environ, {"ALPHA_TOK": secret_val}):
                    code_ver = main(
                        [
                            "--json",
                            "--project-path",
                            str(proj),
                            "verify",
                            "--candidate-config",
                            "app_alpha",
                            "--run-id",
                            "run_alpha_cli",
                        ],
                        stdout=out_cli_ver,
                        stderr=io.StringIO(),
                    )
                self.assertEqual(code_ver, int(ExitCode.OK))
                self.assertNotIn(secret_val, out_cli_ver.getvalue())

                self.assertEqual(
                    main(["--project-path", str(proj), "candidate", "link-spec", "app_alpha", "--spec", "cand_spec"], stdout=io.StringIO(), stderr=io.StringIO()),
                    int(ExitCode.OK),
                )
                self.assertEqual(
                    main(["--project-path", str(proj), "candidate", "unset-env", "app_alpha", "--key", "cand_tok"], stdout=io.StringIO(), stderr=io.StringIO()),
                    int(ExitCode.OK),
                )
                self.assertEqual(
                    main(["--project-path", str(proj), "candidate", "validate", "app_alpha", "--check-env"], stdout=io.StringIO(), stderr=io.StringIO()),
                    int(ExitCode.OK),
                )
        finally:
            server.shutdown()
            server.server_close()

    def test_four_level_precedence_and_candidate_isolation(self) -> None:
        from unittest.mock import patch

        from featureguard.project import ProjectHandle, open_project

        spec, candidate = _spec_and_candidate()
        # Level 1 (ActionBinding.env_refs) overrides Level 2 (exec), Level 3 (CandidateConfig), Level 4 (Global).
        binding = ActionBinding(
            transition_id="TR-CREATE",
            method="POST",
            path_template="/orders?x={{exec_key}}&y={{cand_key}}&z={{glob_key}}",
            headers={"Authorization": "Bearer {{bind_key}}"},
            origin=BindingOrigin.USER_EXPLICIT,
            approval_status=BindingApprovalStatus.APPROVED,
            env_refs={"bind_key": "env:BIND_VAR"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "fg_prec"
            create_project(proj, "PrecedenceDemo")
            save_artifact(proj, ArtifactCategory.REQUIREMENTS, "spec", serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION)
            save_artifact(proj, ArtifactCategory.MODELS, "candidate_model", serialize_enrichment_result(candidate), schema_version=DOMAIN_SERIALIZATION_VERSION)
            msvc = ModelReviewService()
            msvc.approve_candidate(proj, "candidate_model", spec_name="spec", approval_name="approval", approved=True, reviewer_id="rev-1")
            msvc.import_bindings_payload(proj, {"action_bindings": serialize_action_bindings({"TR-CREATE": binding})}, bindings_name="bindings")

            main(
                [
                    "--project-path",
                    str(proj),
                    "candidate",
                    "create",
                    "cand_1",
                    "--target",
                    "http://127.0.0.1:8001",
                    "--env",
                    "bind_key=env:CAND_SHOULD_LOSE",
                    "--env",
                    "exec_key=env:CAND_SHOULD_LOSE_2",
                    "--env",
                    "cand_key=env:CAND_VAR",
                ],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )

            real_handle = open_project(proj)
            patched_resolved = replace(
                real_handle.resolved_config,
                secret_env_refs={
                    "bind_key": "env:GLOB_SHOULD_LOSE",
                    "exec_key": "env:GLOB_SHOULD_LOSE",
                    "cand_key": "env:GLOB_SHOULD_LOSE",
                    "glob_key": "env:GLOB_VAR",
                },
            )
            patched_handle = ProjectHandle(
                root_path=real_handle.root_path,
                metadata=real_handle.metadata,
                config=real_handle.config,
                resolved_config=patched_resolved,
            )

            seen_paths: list[str] = []
            seen_auth: list[str] = []

            class _Handler(BaseHTTPRequestHandler):
                def do_POST(self) -> None:  # noqa: N802
                    seen_paths.append(self.path)
                    seen_auth.append(self.headers.get("Authorization", ""))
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
                with patch("featureguard.services.verification_service.open_project", return_value=patched_handle):
                    vsvc = VerificationService()
                    rec = vsvc.run_verification(
                        proj,
                        candidate_config_name="cand_1",
                        target_base_url=f"http://127.0.0.1:{port}",
                        env_refs={"bind_key": "env:EXEC_SHOULD_LOSE", "exec_key": "env:EXEC_VAR"},
                        secret_environ={
                            "BIND_VAR": "val-bind-1",
                            "EXEC_VAR": "val-exec-2",
                            "CAND_VAR": "val-cand-3",
                            "GLOB_VAR": "val-glob-4",
                        },
                        run_name="run_prec",
                    )
                self.assertEqual(rec.status.value, "completed")
                self.assertEqual(seen_auth, ["Bearer val-bind-1"])
                self.assertEqual(seen_paths, ["/orders?x=val-exec-2&y=val-cand-3&z=val-glob-4"])
            finally:
                server.shutdown()
                server.server_close()
