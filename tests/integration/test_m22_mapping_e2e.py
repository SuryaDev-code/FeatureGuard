"""Cross-process E2E tests for M22.5 `featureguard mapping` CLI and M2 execution."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from featureguard.cli import ExitCode
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import ProvenanceKind
from featureguard.runner.executor import run_sequence
from featureguard.runner.secrets import SecretResolver
from featureguard.services import ContractService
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


def _run_cli(argv: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from featureguard.cli import main; raise SystemExit(main(sys.argv[1:]))",
            *argv,
        ],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _seed(root: Path, base: Path) -> tuple[StateTransition, ...]:
    create_project(root, "M225E2E")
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

    c1 = ClaimSourceRef(requirement_id="REQ-001", claim_ref="c1", provenance=ProvenanceKind.EXPLICIT)
    c2 = ClaimSourceRef(requirement_id="REQ-002", claim_ref="c2", provenance=ProvenanceKind.EXPLICIT)
    trs = (
        StateTransition(transition_id="TR-LOGIN", name="login", entity_name="User", action_claim=c1),
        StateTransition(transition_id="TR-LOGOUT", name="logout", entity_name="User", action_claim=c2),
    )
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
    return trs


class TestM22MappingE2E(unittest.TestCase):
    def test_full_subprocess_workflow_and_m2_loopback_execution(self) -> None:
        secret_token = "stub-secret-token-9f8e7d"
        secret_pass = "stub-secret-pass-1a2b3c"
        captured: dict[str, object] = {}

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length > 0 else b""
                captured["path"] = self.path
                captured["auth"] = self.headers.get("Authorization")
                captured["body"] = json.loads(raw_body.decode("utf-8")) if raw_body else None
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok": true}')

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                root = base / "proj"
                trs = _seed(root, base)

                # 1. mapping template
                tmpl_file = base / "map_tmpl.json"
                r1 = _run_cli(
                    [
                        "--project-path", str(root), "mapping", "template",
                        "--candidate", "cand_auth", "--import", "auth_imp",
                        "--contract", "auth_v1", "--out", str(tmpl_file),
                    ],
                    cwd=base,
                )
                self.assertEqual(r1.returncode, int(ExitCode.OK), msg=r1.stderr)

                # Existing output file refused
                r_exists = _run_cli(
                    [
                        "--project-path", str(root), "mapping", "template",
                        "--candidate", "cand_auth", "--import", "auth_imp",
                        "--contract", "auth_v1", "--out", str(tmpl_file),
                    ],
                    cwd=base,
                )
                self.assertNotEqual(r_exists.returncode, int(ExitCode.OK))

                # Fill template with {{env:NAME}} values so every variable has a source
                mt = json.loads(tmpl_file.read_text(encoding="utf-8"))
                op = mt["operations"][0]
                mt["decisions"][0].update(
                    {
                        "decision": "mapped",
                        "operation_id": op["operation_id"],
                        "payload_draft_id": op["valid_payload_draft_ids"][0],
                        "path_params": {"user_id": "{{env:USER_ID}}"},
                        "headers": {"Authorization": "Bearer {{env:API_TOKEN}}"},
                    }
                )
                mt["decisions"][1]["decision"] = "unmapped"
                filled_file = base / "map_filled.json"
                filled_file.write_text(json.dumps(mt), encoding="utf-8")

                # Missing --confirm fails with INVALID_USAGE
                r_nc = _run_cli(
                    [
                        "--project-path", str(root), "mapping", "record",
                        "--candidate", "cand_auth", "--import", "auth_imp",
                        "--contract", "auth_v1", "--file", str(filled_file),
                        "--reviewer", "alice", "--name", "map_rec",
                    ],
                    cwd=base,
                )
                self.assertEqual(r_nc.returncode, int(ExitCode.INVALID_USAGE))

                # 2. mapping record
                r2 = _run_cli(
                    [
                        "--project-path", str(root), "mapping", "record",
                        "--candidate", "cand_auth", "--import", "auth_imp",
                        "--contract", "auth_v1", "--file", str(filled_file),
                        "--reviewer", "alice", "--name", "map_rec", "--confirm",
                    ],
                    cwd=base,
                )
                self.assertEqual(r2.returncode, int(ExitCode.OK), msg=r2.stderr)
                self.assertIn("TR-LOGOUT", r2.stdout)

                # 3. mapping show
                r3 = _run_cli(
                    ["--json", "--project-path", str(root), "mapping", "show", "map_rec"],
                    cwd=base,
                )
                self.assertEqual(r3.returncode, int(ExitCode.OK), msg=r3.stderr)
                self.assertEqual(json.loads(r3.stdout)["reviewer_id"], "alice")

                # 4. mapping export-drafts
                drafts_file = base / "bindings_draft.json"
                r4 = _run_cli(
                    [
                        "--project-path", str(root), "mapping", "export-drafts",
                        "--mapping", "map_rec", "--candidate", "cand_auth",
                        "--contract", "auth_v1", "--out", str(drafts_file),
                    ],
                    cwd=base,
                )
                self.assertEqual(r4.returncode, int(ExitCode.OK), msg=r4.stderr)
                self.assertIn("pending_approval", r4.stdout)

                # 5. bindings import
                r5 = _run_cli(
                    [
                        "--project-path", str(root), "bindings", "import",
                        "--file", str(drafts_file), "--name", "imported_drafts",
                    ],
                    cwd=base,
                )
                self.assertEqual(r5.returncode, int(ExitCode.OK), msg=r5.stderr)

                # 6. Compile imported draft -> BLOCKED_UNAPPROVED_BINDING
                ms = ModelReviewService()
                bindings, _ = ms.load_bindings(root, "imported_drafts")
                scenario = ValidatedScenario(
                    scenario_id="SC-LOGIN",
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
                art_blocked, _ = _compile_execution(scenario, tr_by_id, bindings, None, False)
                self.assertEqual(art_blocked.status, ExecutionCompilationStatus.BLOCKED_UNAPPROVED_BINDING)

                # 7. Approve a test copy (only approval_status changed) -> compile MUST equal READY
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
                    non_secret_env_refs=orig_b.non_secret_env_refs,
                )
                art_ready, _ = _compile_execution(
                    scenario,
                    tr_by_id,
                    {"TR-LOGIN": approved_b},
                    None,
                    False,
                )
                self.assertEqual(art_ready.status, ExecutionCompilationStatus.READY, msg=art_ready.diagnostics)
                self.assertIsNotNone(art_ready.sequence)

                # 8. Execute with M2 against local loopback stub server
                fake_env = {
                    "USER_ID": "u-42",
                    "API_TOKEN": secret_token,
                    "PASSWORD": secret_pass,
                }
                resolved = SecretResolver(environ=fake_env).resolve(art_ready.required_env_refs)
                trace = run_sequence(
                    f"http://127.0.0.1:{port}",
                    art_ready.sequence,
                    allow_loopback=True,
                    runtime_secrets=resolved,
                )

                self.assertEqual(captured["path"], "/users/u-42/login")
                self.assertEqual(captured["auth"], f"Bearer {secret_token}")
                self.assertEqual(captured["body"]["password"], secret_pass)
                # No secret appears in trace
                trace_repr = repr(trace)
                self.assertNotIn(secret_token, trace_repr)
                self.assertNotIn(secret_pass, trace_repr)

                # 9. Stale contract causes export-drafts to fail non-zero
                cs = ContractService()
                v2_file = base / "openapi_v2.json"
                v2_file.write_text(json.dumps(_SPEC_V2), encoding="utf-8")
                cs.save_contract(root, cs.inspect_file(v2_file), name="auth_v1", overwrite=True)
                r_stale = _run_cli(
                    [
                        "--project-path", str(root), "mapping", "export-drafts",
                        "--mapping", "map_rec", "--candidate", "cand_auth",
                        "--contract", "auth_v1", "--out", str(base / "stale_out.json"),
                    ],
                    cwd=base,
                )
                self.assertNotEqual(r_stale.returncode, int(ExitCode.OK))
                self.assertFalse((base / "stale_out.json").exists())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
