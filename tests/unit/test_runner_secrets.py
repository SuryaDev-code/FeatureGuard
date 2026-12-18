"""Unit and security tests for M9.6A secret-reference foundation and runner injection."""

from collections.abc import Iterator, Mapping
import copy
import json
from pathlib import Path
import pickle
import tempfile
import unittest

import httpx

from featureguard.models import TestSequence, TestStep
from featureguard.oracle.evaluator import evaluate_spec
from featureguard.oracle.models import (
    AssertionKind,
    OracleAssertion,
    OracleMapping,
    RequirementBinding,
    SequenceStepScope,
)
from featureguard.orchestrator import WorkflowStatus
from featureguard.project import ArtifactCategory, create_project, save_artifact
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.runner import (
    EmptySecretReferenceError,
    MalformedSecretReferenceError,
    MissingSecretReferenceError,
    ResolvedSecretMap,
    SecretReference,
    SecretResolver,
    run_sequence,
)
from featureguard.runner.variables import MissingVariableError, substitute_string
from featureguard.services import (
    DOMAIN_SERIALIZATION_VERSION,
    ReportService,
    RunRecord,
    serialize_run_record,
)


class _StrictTrackingEnviron(Mapping[str, str]):
    """Mapping that forbids iteration and records every single-key lookup."""

    def __init__(self, data: dict[str, str]) -> None:
        self._data = dict(data)
        self.accessed_keys: list[str] = []

    def __getitem__(self, key: str) -> str:
        self.accessed_keys.append(key)
        return self._data[key]

    def get(self, key: str, default: str | None = None) -> str | None:  # type: ignore[override]
        self.accessed_keys.append(key)
        return self._data.get(key, default)

    def __iter__(self) -> Iterator[str]:
        raise AssertionError("SecretResolver must never iterate over the environment mapping.")

    def __len__(self) -> int:
        raise AssertionError("SecretResolver must never inspect environment size.")


class TestSecretReference(unittest.TestCase):
    """Tests for SecretReference parsing, validation, and safe representations."""

    def test_valid_references(self) -> None:
        ref = SecretReference.parse("env:FEATUREGUARD_TEST_TOKEN")
        self.assertEqual(ref.raw_ref, "env:FEATUREGUARD_TEST_TOKEN")
        self.assertEqual(ref.env_var_name, "FEATUREGUARD_TEST_TOKEN")
        self.assertEqual(ref.scheme, "env")
        self.assertTrue(ref.is_secret)

        non_secret = SecretReference.parse("env:_PORT_2", is_secret=False)
        self.assertEqual(non_secret.env_var_name, "_PORT_2")
        self.assertFalse(non_secret.is_secret)

    def test_invalid_names_schemes_whitespace_and_control_chars(self) -> None:
        bad_refs = [
            "",
            "   ",
            "FEATUREGUARD_TEST_TOKEN",
            "file:FEATUREGUARD_TEST_TOKEN",
            "vault:FEATUREGUARD_TEST_TOKEN",
            "env:",
            "env:123_BAD",
            "env:BAD-NAME",
            "env:BAD.NAME",
            "env:BAD$NAME",
            " env:VALID_NAME",
            "env:VALID_NAME ",
            "env:VALID\nNAME",
            "env:VALID\x00NAME",
            f"env:{'A' * 129}",
        ]
        for raw in bad_refs:
            with self.subTest(raw=raw):
                with self.assertRaises(MalformedSecretReferenceError):
                    SecretReference.parse(raw)

    def test_safe_representations(self) -> None:
        ref = SecretReference.parse("env:API_KEY")
        self.assertEqual(str(ref), "env:API_KEY")
        self.assertEqual(repr(ref), "SecretReference(raw_ref='env:API_KEY', is_secret=True)")


class TestSecretResolverAndResolvedMap(unittest.TestCase):
    """Tests for allowlist-only SecretResolver and ephemeral ResolvedSecretMap."""

    def test_successful_resolution_allowlist_only(self) -> None:
        env = _StrictTrackingEnviron(
            {
                "FG_TOKEN": "super-secret-token-123",
                "FG_API_KEY": "key-value-456",
                "UNDECLARED_SECRET": "must-never-be-read",
            }
        )
        resolver = SecretResolver(environ=env)
        resolved = resolver.resolve(["env:FG_TOKEN", "env:FG_API_KEY"])

        self.assertEqual(env.accessed_keys, ["FG_TOKEN", "FG_API_KEY"])
        self.assertEqual(resolved.keys(), ("env:FG_TOKEN", "env:FG_API_KEY"))
        self.assertEqual(len(resolved), 2)
        self.assertIn("env:FG_TOKEN", resolved)
        self.assertNotIn("UNDECLARED_SECRET", resolved)

        # Representations and serialization never expose secret values.
        self.assertNotIn("super-secret-token-123", repr(resolved))
        self.assertNotIn("key-value-456", repr(resolved))
        self.assertIn("<REDACTED>", repr(resolved))
        self.assertEqual(str(resolved), "ResolvedSecretMap(<REDACTED>)")
        with self.assertRaises(TypeError):
            pickle.dumps(resolved)
        with self.assertRaises(TypeError):
            resolved.__getstate__()

    def test_logical_mapping_resolution_and_clear(self) -> None:
        resolver = SecretResolver(environ={"FG_TOKEN": "tok-abc-999"})
        resolved = resolver.resolve({"api_token": "env:FG_TOKEN"})
        items = list(resolved.iter_execution_items())
        self.assertEqual(items, [("api_token", "tok-abc-999", True)])
        resolved.clear()
        self.assertEqual(len(resolved), 0)
        self.assertEqual(resolved.keys(), ())

    def test_missing_vs_empty_and_safe_exceptions(self) -> None:
        env = {"EMPTY_VAR": "", "OTHER_SECRET": "do-not-leak-me"}
        resolver = SecretResolver(environ=env)

        with self.assertRaises(MissingSecretReferenceError) as missing_ctx:
            resolver.resolve(["env:MISSING_VAR"])
        self.assertIn("MISSING_VAR", str(missing_ctx.exception))
        self.assertNotIn("do-not-leak-me", str(missing_ctx.exception))

        with self.assertRaises(EmptySecretReferenceError) as empty_ctx:
            resolver.resolve(["env:EMPTY_VAR"])
        self.assertIn("EMPTY_VAR", str(empty_ctx.exception))
        self.assertNotIn("do-not-leak-me", str(empty_ctx.exception))

        allowed_empty = resolver.resolve(["env:EMPTY_VAR"], allow_empty=True)
        self.assertEqual(list(allowed_empty.iter_execution_items()), [("env:EMPTY_VAR", "", True)])

    def test_empty_map_behaviour(self) -> None:
        empty = ResolvedSecretMap()
        self.assertEqual(len(empty), 0)
        self.assertEqual(empty.keys(), ())
        self.assertEqual(str(empty), "ResolvedSecretMap(<REDACTED>)")


class TestRunnerSecretInjectionAndRedaction(unittest.TestCase):
    """Tests for M2 run_sequence runtime_secrets injection and redaction."""

    def test_existing_calls_without_runtime_secrets_unchanged(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/login":
                return httpx.Response(200, json={"access_token": "dyn-tok-12345"})
            if request.url.path == "/items":
                assert request.headers["authorization"] == "Bearer dyn-tok-12345"
                return httpx.Response(200, json={"ok": True})
            return httpx.Response(404)

        seq = TestSequence(
            sequence_id="SEQ-LEGACY",
            name="Legacy",
            steps=(
                TestStep("S1", "POST", "/login", extract_vars={"tok": "$.access_token"}),
                TestStep("S2", "GET", "/items", headers={"Authorization": "Bearer {{tok}}"}),
            ),
        )
        trace = run_sequence("http://127.0.0.1:8000", seq, transport=httpx.MockTransport(handler))
        self.assertFalse(trace.aborted)
        self.assertEqual([obs.status_code for obs in trace.observations], [200, 200])

    def test_invalid_runtime_secrets_type_rejected(self) -> None:
        seq = TestSequence(
            sequence_id="SEQ-BAD-TYPE",
            name="BadType",
            steps=(TestStep("S1", "GET", "/health"),),
        )
        with self.assertRaises(TypeError):
            run_sequence("http://127.0.0.1:8000", seq, runtime_secrets={"a": "b"})  # type: ignore[arg-type]

    def test_runtime_secrets_substituted_and_redacted_across_all_surfaces(self) -> None:
        secret_a = "s3cr3t token/with+chars"
        secret_b = "second-secret-999"
        short_secret = "k9"
        non_secret_val = "staging-env"

        seen_requests: list[tuple[str, str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_requests.append(
                (
                    str(request.url),
                    request.headers.get("authorization", ""),
                    request.content.decode("utf-8"),
                )
            )
            return httpx.Response(
                200,
                json={
                    "echo_a": secret_a,
                    "echo_b": secret_b,
                    "mode": non_secret_val,
                },
            )

        resolver = SecretResolver(
            environ={
                "FG_SEC_A": secret_a,
                "FG_SEC_B": secret_b,
                "FG_SHORT": short_secret,
                "FG_ENV": non_secret_val,
            }
        )
        runtime_secrets = resolver.resolve(
            [
                SecretReference.parse("env:FG_SEC_A"),
                SecretReference.parse("env:FG_SEC_B"),
                SecretReference.parse("env:FG_SHORT"),
                SecretReference.parse("env:FG_ENV", is_secret=False),
            ]
        )

        seq = TestSequence(
            sequence_id="SEQ-SEC",
            name="SecretInjection",
            steps=(
                TestStep(
                    "S1",
                    "POST",
                    "/verify?k={{env:FG_SHORT}}&env={{env:FG_ENV}}",
                    headers={
                        "Authorization": "Bearer {{env:FG_SEC_A}}",
                        "X-Custom": "{{env:FG_SEC_B}}",
                    },
                    body={"nested": {"token_value": "{{env:FG_SEC_B}}", "env": "{{env:FG_ENV}}"}},
                ),
            ),
        )

        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=httpx.MockTransport(handler),
            runtime_secrets=runtime_secrets,
        )
        self.assertFalse(trace.aborted)
        self.assertEqual(len(seen_requests), 1)
        req_url, req_auth, req_body = seen_requests[0]
        self.assertIn("k=k9", req_url)
        self.assertIn("env=staging-env", req_url)
        self.assertEqual(req_auth, f"Bearer {secret_a}")
        self.assertIn(secret_b, req_body)

        # TestSequence itself still holds references, never resolved values.
        self.assertIn("{{env:FG_SEC_A}}", seq.steps[0].headers["Authorization"])
        self.assertNotIn(secret_a, repr(seq))

        # Persisted observation redacts all secrets (raw, URL-encoded, short) while keeping non-secret.
        obs = trace.observations[0]
        serialized_obs = json.dumps(
            {
                "summary": obs.request_summary,
                "body": obs.response_body,
                "error": obs.error,
            }
        )
        self.assertNotIn(secret_a, serialized_obs)
        self.assertNotIn(secret_b, serialized_obs)
        self.assertNotIn("k=k9", serialized_obs)
        self.assertIn("k=<REDACTED>", serialized_obs)
        self.assertIn("staging-env", serialized_obs)

    def test_transport_exception_with_multiple_and_encoded_secrets_is_redacted(self) -> None:
        secret_one = "alpha+beta/secret"
        secret_two = "omega-secret-888"

        def failing_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(
                f"Failed connecting to {request.url} with secret={secret_two}",
                request=request,
            )

        resolver = SecretResolver(environ={"S1": secret_one, "S2": secret_two})
        runtime_secrets = resolver.resolve({"s1": "env:S1", "s2": "env:S2"})

        seq = TestSequence(
            sequence_id="SEQ-ERR",
            name="TransportError",
            steps=(
                TestStep(
                    "S1",
                    "GET",
                    "/check?a={{s1}}&b={{s2}}",
                    headers={"Authorization": "Bearer {{s1}}"},
                ),
            ),
        )
        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=httpx.MockTransport(failing_handler),
            runtime_secrets=runtime_secrets,
        )
        self.assertTrue(trace.aborted)
        self.assertIsNotNone(trace.abort_reason)
        assert trace.abort_reason is not None
        self.assertNotIn(secret_one, trace.abort_reason)
        self.assertNotIn("alpha%2Bbeta%2Fsecret", trace.abort_reason)
        self.assertNotIn(secret_two, trace.abort_reason)
        self.assertIn("<REDACTED>", trace.abort_reason)
        self.assertEqual(trace.observations[0].error, trace.abort_reason)


class TestAdversarialSecretAudit(unittest.TestCase):
    """Adversarial M9.6A security tests covering short secrets, braces, DNS failures, and reports."""

    def test_resolved_map_blocks_copy_format_json_and_duplicate_downgrade(self) -> None:
        resolver = SecretResolver(environ={"DUP": "secret-dup-val"})
        resolved = resolver.resolve(
            [
                SecretReference.parse("env:DUP", is_secret=True),
                SecretReference.parse("env:DUP", is_secret=False),
            ]
        )
        self.assertTrue(resolved.is_secret_key("env:DUP"))
        self.assertEqual(f"{resolved}", "ResolvedSecretMap(<REDACTED>)")
        with self.assertRaises(TypeError):
            copy.copy(resolved)
        with self.assertRaises(TypeError):
            copy.deepcopy(resolved)
        with self.assertRaises(TypeError):
            json.dumps(resolved)

    def test_braces_in_secret_and_repeated_placeholders_single_pass(self) -> None:
        val = "abc{{not_a_var}}xyz"
        out = substitute_string("{{env:S1}}-{{env:S1}}", {"env:S1": val})
        self.assertEqual(out, f"{val}-{val}")

        with self.assertRaises(MissingVariableError) as ctx:
            substitute_string("Bearer {{env:UNRESOLVED}}", {"env:S1": val})
        self.assertIn("env:UNRESOLVED", str(ctx.exception))
        self.assertNotIn(val, str(ctx.exception))

    def test_short_secrets_redacted_in_headers_leaf_json_and_extracted_vars_without_corruption(
        self,
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"echo_pin": "ab", "echo_a": "a", "status": "active"},
            )

        resolver = SecretResolver(environ={"P2": "ab", "P1": "a"})
        runtime_secrets = resolver.resolve({"p2": "env:P2", "p1": "env:P1"})

        seq = TestSequence(
            sequence_id="SEQ-SHORT",
            name="ShortSecrets",
            steps=(
                TestStep(
                    "S1",
                    "GET",
                    "/check?pin={{p2}}",
                    headers={"X-Pin": "{{p2}}", "Accept": "application/json"},
                    extract_vars={"pin_echo": "$.echo_pin"},
                ),
            ),
        )
        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=httpx.MockTransport(handler),
            runtime_secrets=runtime_secrets,
        )
        self.assertFalse(trace.aborted)
        obs = trace.observations[0]
        self.assertIn("X-Pin=<REDACTED>", obs.request_summary)
        self.assertIn("Accept=application/json", obs.request_summary)
        self.assertIn("pin=<REDACTED>", obs.request_summary)
        self.assertEqual(obs.response_body["echo_pin"], "<REDACTED>")
        self.assertEqual(obs.response_body["echo_a"], "<REDACTED>")
        # Ordinary JSON text is not corrupted by short secret "a".
        self.assertEqual(obs.response_body["status"], "active")
        self.assertEqual(obs.extracted_vars["pin_echo"], "<REDACTED>")

    def test_target_validation_failure_and_timeout_do_not_leak_secrets(self) -> None:
        secret = "top-secret-dns-999"
        resolver = SecretResolver(environ={"TOK": secret})
        runtime_secrets = resolver.resolve({"tok": "env:TOK"})

        # 1. Target URL validation / DNS policy failure (private IP blocked by default)
        seq = TestSequence(
            sequence_id="SEQ-DNS",
            name="DNSFail",
            steps=(TestStep("S1", "GET", "/items?token={{tok}}"),),
        )
        trace_dns = run_sequence(
            "http://10.0.0.1:8000",
            seq,
            allow_private_network=False,
            runtime_secrets=runtime_secrets,
        )
        self.assertTrue(trace_dns.aborted)
        self.assertNotIn(secret, trace_dns.abort_reason or "")

        # 2. Timeout exception containing request URL with secret
        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout(f"Timed out calling {request.url}", request=request)

        trace_timeout = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=httpx.MockTransport(timeout_handler),
            runtime_secrets=runtime_secrets,
        )
        self.assertTrue(trace_timeout.aborted)
        assert trace_timeout.abort_reason is not None
        self.assertNotIn(secret, trace_timeout.abort_reason)
        self.assertIn("<REDACTED>", trace_timeout.abort_reason)

    def test_persisted_json_and_markdown_reports_never_contain_resolved_secrets(self) -> None:
        secret = 'sec"with+chars/99'
        resolver = SecretResolver(environ={"API_TOK": secret})
        runtime_secrets = resolver.resolve(["env:API_TOK"])

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"ok": True, "echo": secret})

        seq = TestSequence(
            sequence_id="SEQ-REP",
            name="ReportRedaction",
            steps=(
                TestStep(
                    "S1",
                    "POST",
                    "/auth?k={{env:API_TOK}}",
                    headers={"Authorization": "Bearer {{env:API_TOK}}"},
                    body={"raw": "{{env:API_TOK}}"},
                ),
            ),
        )
        trace = run_sequence(
            "http://127.0.0.1:8000",
            seq,
            transport=httpx.MockTransport(handler),
            runtime_secrets=runtime_secrets,
        )

        text = "User authenticates with token."
        span = SourceSpan(0, len(text), 1, 1, text)
        spec = ExpectedBehaviourSpec(
            spec_id="SPEC-SEC",
            original_text_sha256="a" * 64,
            normalized_text_sha256="b" * 64,
            requirements=(
                AtomicRequirement(
                    requirement_id="REQ-001",
                    title="Auth",
                    actor=None,
                    preconditions=(),
                    action=ProvenancedClaim("authenticates", ProvenanceKind.EXPLICIT, span),
                    expected_outcomes=(ProvenancedClaim("ok", ProvenanceKind.EXPLICIT, span),),
                    constraints=(),
                    invariants=(),
                    source_span=span,
                    status=RequirementStatus.CLEAR,
                ),
            ),
        )
        mapping = OracleMapping(
            spec_id="SPEC-SEC",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope("SEQ-REP", ("S1",)),),
                    target_assertions=(
                        OracleAssertion(
                            "A-1",
                            "expected_outcomes[0]",
                            "SEQ-REP",
                            "S1",
                            AssertionKind.HTTP_STATUS,
                            requirement_id="REQ-001",
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        report = evaluate_spec(spec, mapping, {"SEQ-REP": seq}, {"SEQ-REP": trace})

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "fg_sec_proj"
            handle = create_project(proj, "SecretReportAudit")
            record = RunRecord(
                workflow_id="WF-SEC-001",
                project_id=handle.metadata.project_id,
                status=WorkflowStatus.COMPLETED,
                spec_id=spec.spec_id,
                verification_report=report,
            )
            save_artifact(
                proj,
                ArtifactCategory.RUNS,
                "run_sec",
                serialize_run_record(record),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            rep_svc = ReportService()
            json_path = rep_svc.export_run_json(proj, "run_sec")
            md_path, md_text = rep_svc.export_run_markdown(proj, "run_sec")

            raw_json = json_path.read_text(encoding="utf-8")
            raw_md = md_path.read_text(encoding="utf-8")
            for forbidden in (secret, "sec%22with%2Bchars%2F99", 'sec\\"with+chars/99'):
                self.assertNotIn(forbidden, raw_json)
                self.assertNotIn(forbidden, raw_md)
                self.assertNotIn(forbidden, md_text)
