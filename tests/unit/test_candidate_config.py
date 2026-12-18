"""Unit and security tests for M9.6C CandidateConfig, serialization, and CandidateService."""

from dataclasses import FrozenInstanceError
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from featureguard.project import (
    ArtifactCategory,
    CandidateConfig,
    ProjectConfigError,
    ProjectValidationError,
    create_project,
    save_artifact,
)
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
    CandidateService,
    ServiceNotFoundError,
    ServiceSerializationError,
    ServiceValidationError,
    deserialize_candidate_config,
    serialize_candidate_config,
    serialize_spec,
)


def _dummy_spec(spec_id: str = "SPEC-CAND") -> ExpectedBehaviourSpec:
    text = "User can view health."
    span = SourceSpan(0, len(text), 1, 1, text)
    return ExpectedBehaviourSpec(
        spec_id=spec_id,
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="Health",
                actor=None,
                preconditions=(),
                action=ProvenancedClaim("view health", ProvenanceKind.EXPLICIT, span),
                expected_outcomes=(ProvenancedClaim("200", ProvenanceKind.EXPLICIT, span),),
                constraints=(),
                invariants=(),
                source_span=span,
                status=RequirementStatus.CLEAR,
            ),
        ),
    )


class TestCandidateConfigDomainModel(unittest.TestCase):
    """Domain model validation, immutability, and fingerprint determinism tests."""

    def test_valid_candidate_config_is_immutable_and_deterministic(self) -> None:
        c1 = CandidateConfig(
            candidate_name="student_complete",
            description="Complete Student API",
            target_base_url="http://127.0.0.1:8001",
            env_refs={"b": "env:VAR_B", "a": "env:VAR_A"},
            non_secret_env_refs=("b",),
        )
        c2 = CandidateConfig(
            candidate_name="student_complete",
            description="Complete Student API",
            target_base_url="http://127.0.0.1:8001",
            env_refs={"a": "env:VAR_A", "b": "env:VAR_B"},
            non_secret_env_refs=("b",),
        )
        self.assertEqual(c1.config_fingerprint, c2.config_fingerprint)
        with self.assertRaises(FrozenInstanceError):
            c1.description = "mutated"  # type: ignore[misc]

        c3 = CandidateConfig(
            candidate_name="student_complete",
            description="Complete Student API",
            target_base_url="http://127.0.0.1:8002",
            env_refs={"a": "env:VAR_A", "b": "env:VAR_B"},
            non_secret_env_refs=("b",),
        )
        self.assertNotEqual(c1.config_fingerprint, c3.config_fingerprint)

    def test_invalid_names_urls_policies_env_refs_and_schema(self) -> None:
        for bad_name in ("", "../escape", "bad/name", "cand.json"):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(ProjectValidationError):
                    CandidateConfig(candidate_name=bad_name)

        with self.assertRaises(ProjectConfigError):
            CandidateConfig(candidate_name="c1", target_base_url="http://127.0.0.1:8001", allow_loopback=False)

        with self.assertRaises(ProjectConfigError):
            CandidateConfig(candidate_name="c1", target_base_url="http://10.0.0.5:8001", allow_private_network=False)

        with self.assertRaises(ProjectConfigError):
            CandidateConfig(candidate_name="c1", target_base_url="http://127.0.0.1:99999")

        with self.assertRaises(ProjectConfigError):
            CandidateConfig(candidate_name="c1", env_refs={"tok": "plaintext-secret"})

        with self.assertRaises(ProjectConfigError):
            CandidateConfig(candidate_name="c1", schema_version="9.9")

    def test_serialization_roundtrip_and_tamper_detection(self) -> None:
        cfg = CandidateConfig(
            candidate_name="app_a",
            target_base_url="http://127.0.0.1:8001",
            env_refs={"tok": "env:APP_A_TOK"},
        )
        raw = serialize_candidate_config(cfg)
        loaded = deserialize_candidate_config(raw)
        self.assertEqual(loaded.config_fingerprint, cfg.config_fingerprint)

        raw_tampered = dict(raw)
        raw_tampered["target_base_url"] = "http://127.0.0.1:8999"
        with self.assertRaises(ServiceSerializationError):
            deserialize_candidate_config(raw_tampered)

        raw_bad_ver = dict(raw)
        raw_bad_ver["schema_version"] = "2.0"
        with self.assertRaises(ServiceSerializationError):
            deserialize_candidate_config(raw_bad_ver)


class TestCandidateService(unittest.TestCase):
    """Persistence, CRUD, validation, import/export, and security tests for CandidateService."""

    def test_crud_env_refs_link_spec_and_overwrite_protection(self) -> None:
        svc = CandidateService()
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            create_project(proj, "CandDemo")
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                "spec_a",
                serialize_spec(_dummy_spec()),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            cfg, path = svc.create_candidate(
                proj,
                "student_complete",
                target_base_url="http://127.0.0.1:8001",
                description="Complete app",
                env_refs={"api_tok": "env:COMPLETE_TOK"},
            )
            self.assertTrue(path.is_file())
            self.assertEqual(path.parent.name, "candidates")

            with self.assertRaises(ServiceValidationError):
                svc.create_candidate(proj, "student_complete", overwrite=False)

            listed = svc.list_candidates(proj)
            self.assertEqual([c.candidate_name for c in listed], ["student_complete"])

            linked = svc.link_specification(proj, "student_complete", "spec_a")
            self.assertEqual(linked.spec_name, "spec_a")
            self.assertNotEqual(linked.config_fingerprint, cfg.config_fingerprint)

            updated_env = svc.set_env_reference(proj, "student_complete", "mode", "env:APP_MODE", non_secret=True)
            self.assertEqual(updated_env.env_refs["mode"], "env:APP_MODE")
            self.assertEqual(updated_env.non_secret_env_refs, ("mode",))

            removed_env = svc.unset_env_reference(proj, "student_complete", "mode")
            self.assertNotIn("mode", removed_env.env_refs)

            with self.assertRaises(ServiceNotFoundError):
                svc.unset_env_reference(proj, "student_complete", "missing_key")

    def test_static_vs_env_validation_and_corrupt_json(self) -> None:
        svc = CandidateService()
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            create_project(proj, "ValDemo")
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                "spec_ok",
                serialize_spec(_dummy_spec()),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
            svc.create_candidate(
                proj,
                "app1",
                spec_name="spec_ok",
                env_refs={"t1": "env:V_OK", "t2": "env:V_MISS", "t3": "env:V_EMPTY"},
            )

            # Static validation never invokes SecretResolver or reads declared env vars.
            with patch("featureguard.services.candidate_service.SecretResolver") as mock_resolver:
                static_res = svc.validate_candidate(proj, "app1", check_env=False)
                mock_resolver.assert_not_called()
            self.assertTrue(static_res.is_valid)
            self.assertFalse(static_res.env_checked)
            self.assertTrue(all(st == "unchecked" for _, _, st in static_res.env_statuses))

            # Env validation checks declared refs without exposing values.
            env_res = svc.validate_candidate(
                proj,
                "app1",
                check_env=True,
                environ={"V_OK": "secret-val-123", "V_EMPTY": ""},
            )
            self.assertFalse(env_res.is_valid)
            self.assertEqual(
                dict((k, st) for k, _, st in env_res.env_statuses),
                {"t1": "ok", "t2": "missing", "t3": "empty"},
            )
            self.assertNotIn("secret-val-123", json.dumps(env_res.issues))

            # Corrupt JSON is rejected cleanly.
            (proj / "candidates" / "corrupt.json").write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ServiceValidationError):
                svc.get_candidate(proj, "corrupt")

    def test_export_import_and_symlink_protection(self) -> None:
        svc = CandidateService()
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            create_project(proj, "ExportDemo")
            svc.create_candidate(
                proj,
                "cand_a",
                target_base_url="http://127.0.0.1:8001",
                env_refs={"tok": "env:TOK_A"},
            )
            out_file = Path(tmp) / "exported.json"
            svc.export_candidate(proj, "cand_a", out_file)
            self.assertTrue(out_file.is_file())

            with self.assertRaises(ServiceValidationError):
                svc.export_candidate(proj, "cand_a", out_file, overwrite=False)

            imported, _ = svc.import_candidate(proj, out_file, name="cand_b")
            self.assertEqual(imported.candidate_name, "cand_b")

            # Symlink check when OS permits symlinks.
            link_path = Path(tmp) / "link.json"
            try:
                os.symlink(out_file, link_path)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks require elevated privileges on this Windows host.")
            with self.assertRaises(ServiceValidationError):
                svc.import_candidate(proj, link_path, name="cand_sym")
