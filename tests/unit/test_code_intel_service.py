"""Unit tests for M9.4A CodeIntelService and code-analysis serialization."""

from pathlib import Path
import tempfile
import unittest

from featureguard.code_intel import EvidenceOrigin, FrameworkKind, ScannerLimits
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
    CodeIntelService,
    CodeIntelServiceResult,
    DOMAIN_SERIALIZATION_VERSION,
    RequirementReviewService,
    ServiceNotFoundError,
    ServiceSerializationError,
    ServiceValidationError,
    deserialize_code_analysis,
    serialize_code_analysis,
    serialize_spec,
)


def _span(full: str, sub: str, line: int) -> SourceSpan:
    start = full.index(sub)
    return SourceSpan(start, start + len(sub), line, line, sub)


def _sample_spec() -> ExpectedBehaviourSpec:
    line1 = "A customer can create an order in draft status."
    line2 = "A customer can export an invoice PDF."
    text = f"{line1}\n{line2}"
    return ExpectedBehaviourSpec(
        spec_id="SPEC-001",
        original_text_sha256="a" * 64,
        normalized_text_sha256="b" * 64,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="Create order",
                source_span=_span(text, line1, 1),
                actor=None,
                preconditions=(),
                action=ProvenancedClaim(
                    "create an order",
                    ProvenanceKind.EXPLICIT,
                    _span(text, "create an order", 1),
                ),
                expected_outcomes=(
                    ProvenancedClaim(
                        "order in draft status",
                        ProvenanceKind.EXPLICIT,
                        _span(text, "in draft status", 1),
                    ),
                ),
                constraints=(),
                invariants=(),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-002",
                title="Export invoice",
                source_span=_span(text, line2, 2),
                actor=None,
                preconditions=(),
                action=ProvenancedClaim(
                    "export an invoice PDF",
                    ProvenanceKind.EXPLICIT,
                    _span(text, "export an invoice PDF", 2),
                ),
                expected_outcomes=(
                    ProvenancedClaim(
                        "invoice PDF downloaded",
                        ProvenanceKind.EXPLICIT,
                        _span(text, "export an invoice PDF", 2),
                    ),
                ),
                constraints=(),
                invariants=(),
                status=RequirementStatus.CLEAR,
            ),
        ),
    )


def _write_fastapi_candidate(src_dir: Path) -> None:
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "schemas.py").write_text(
        "from pydantic import BaseModel\n\n"
        "class OrderCreate(BaseModel):\n"
        "    item_name: str\n"
        "    quantity: int = 1\n",
        encoding="utf-8",
    )
    (src_dir / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "from schemas import OrderCreate\n\n"
        "app = FastAPI()\n\n"
        "@app.post('/orders', status_code=201)\n"
        "def create_order(payload: OrderCreate):\n"
        "    return {'status': 'draft'}\n",
        encoding="utf-8",
    )


class CodeIntelServiceTests(unittest.TestCase):
    def test_analyze_source_without_and_with_spec_and_unmapped_requirements(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "candidate_app"
            _write_fastapi_candidate(src)

            svc = CodeIntelService()
            # 1. Without spec or workspace
            res_plain = svc.analyze_source(src)
            self.assertIsInstance(res_plain, CodeIntelServiceResult)
            self.assertFalse(res_plain.from_cache)
            self.assertIsNone(res_plain.spec_id)
            self.assertEqual(res_plain.result.traceability_links, ())
            self.assertEqual(res_plain.unmapped_requirement_ids, ())
            self.assertGreaterEqual(len(res_plain.result.evidence.routes), 1)
            route = res_plain.result.evidence.routes[0]
            self.assertEqual(route.framework, FrameworkKind.FASTAPI)
            self.assertEqual(route.http_method, "POST")
            self.assertEqual(route.path, "/orders")
            self.assertGreaterEqual(len(res_plain.result.evidence.schemas), 1)
            self.assertGreaterEqual(len(res_plain.result.evidence.dependencies), 1)

            # Evidence lookup works for route and schema and rejects unknown IDs
            ev_route = svc.find_evidence(res_plain.result, route.route_id)
            self.assertTrue(ev_route["advisory"])
            self.assertEqual(ev_route["target_kind"], "route")
            schema = res_plain.result.evidence.schemas[0]
            ev_schema = svc.find_evidence(res_plain.result, schema.schema_id)
            self.assertEqual(ev_schema["target_kind"], "schema")
            with self.assertRaises(ServiceNotFoundError):
                svc.find_evidence(res_plain.result, "NONEXISTENT-ID")

            # 2. With workspace & spec -> traceability + unmapped REQ-002
            proj = root / "fg_proj"
            create_project(proj, "OrdersDemo")
            save_artifact(
                proj,
                ArtifactCategory.REQUIREMENTS,
                "spec",
                serialize_spec(_sample_spec()),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
            )

            res_traced = svc.analyze_source(
                src,
                project_root=proj,
                spec_name="spec",
                save_as="scan_01",
            )
            self.assertFalse(res_traced.from_cache)
            self.assertEqual(res_traced.spec_id, "SPEC-001")
            self.assertEqual(res_traced.saved_artifact_name, "scan_01")
            self.assertTrue(
                any(link.requirement_id == "REQ-001" for link in res_traced.result.traceability_links)
            )
            for link in res_traced.result.traceability_links:
                self.assertEqual(link.origin, EvidenceOrigin.INFERRED_RELATIONSHIP)
            self.assertIn("REQ-002", res_traced.unmapped_requirement_ids)

            summary = svc.summarize_traceability(res_traced)
            self.assertTrue(summary["advisory"])
            self.assertFalse(summary["authoritative_for_verdicts"])
            self.assertIn("do not imply missing runtime", summary["note"])

            # Verify featureguard.json was NOT polluted with candidate_root_path
            manifest = (proj / "featureguard.json").read_text(encoding="utf-8")
            self.assertNotIn("candidate_root_path", manifest)

            # 3. Persistence & retrieval sets from_cache=True and enforces overwrite
            listed = svc.list_analyses(proj)
            self.assertEqual([item.name for item in listed], ["scan_01"])
            loaded = svc.load_analysis(proj, "scan_01")
            self.assertTrue(loaded.from_cache)
            self.assertEqual(loaded.analysis_id, res_traced.analysis_id)
            self.assertEqual(loaded.unmapped_requirement_ids, res_traced.unmapped_requirement_ids)
            with self.assertRaises(ServiceValidationError):
                svc.analyze_source(src, project_root=proj, save_as="scan_01", overwrite=False)
            with self.assertRaises(ServiceNotFoundError):
                svc.load_analysis(proj, "missing_scan")

    def test_edge_cases_empty_missing_malformed_unsupported_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            svc = CodeIntelService(RequirementReviewService())

            # Missing source directory
            with self.assertRaises(ServiceValidationError):
                svc.analyze_source(root / "does_not_exist")

            # Empty source directory
            empty_dir = root / "empty"
            empty_dir.mkdir()
            res_empty = svc.analyze_source(empty_dir)
            self.assertEqual(res_empty.result.evidence.files, ())
            self.assertEqual(res_empty.result.evidence.routes, ())

            # Malformed python + unsupported framework decorator + scanner limits
            mixed_dir = root / "mixed"
            mixed_dir.mkdir()
            (mixed_dir / "broken.py").write_text("def oops(:\n    pass\n", encoding="utf-8")
            (mixed_dir / "custom.py").write_text(
                "class Router:\n"
                "    def get(self, p): return lambda fn: fn\n"
                "custom_router = Router()\n"
                "@custom_router.get('/health')\n"
                "def health():\n    return 'ok'\n",
                encoding="utf-8",
            )
            res_mixed = svc.analyze_source(mixed_dir)
            self.assertTrue(any("SYNTAX" in iss.code.upper() for iss in res_mixed.result.evidence.issues))
            self.assertTrue(
                any(r.framework == FrameworkKind.UNKNOWN for r in res_mixed.result.evidence.routes)
            )

            # Scanner limit max_files=1 triggers truncated=True
            res_limited = svc.analyze_source(mixed_dir, limits=ScannerLimits(max_files=1))
            self.assertTrue(res_limited.result.evidence.truncated)

    def test_serialization_roundtrip_and_malformed_or_incompatible_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "app"
            _write_fastapi_candidate(src)
            res = CodeIntelService().analyze_source(src)
            payload = serialize_code_analysis(res)
            self.assertTrue(payload["advisory"])

            restored = deserialize_code_analysis(payload)
            self.assertTrue(restored.from_cache)
            self.assertEqual(restored.analysis_id, res.analysis_id)
            self.assertEqual(restored.result.evidence.routes, res.result.evidence.routes)

            bad_version = dict(payload)
            bad_version["schema_version"] = "99.0"
            with self.assertRaises(ServiceSerializationError):
                deserialize_code_analysis(bad_version)

            bad_advisory = dict(payload)
            bad_advisory["advisory"] = False
            with self.assertRaises(ServiceSerializationError):
                deserialize_code_analysis(bad_advisory)

            with self.assertRaises(ServiceSerializationError):
                deserialize_code_analysis({"unexpected": "shape"})


if __name__ == "__main__":
    unittest.main()
