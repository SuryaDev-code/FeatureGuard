"""Integration tests for the end-to-end M5 Code Intelligence pipeline and traceability."""

from dataclasses import FrozenInstanceError
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from featureguard.code_intel import (
    EvidenceOrigin,
    FrameworkKind,
    MatchStrength,
    ScannerLimits,
    analyze_codebase,
    analyze_codebase_with_traceability,
)
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)


def _span(text: str) -> SourceSpan:
    return SourceSpan(
        char_start=0,
        char_end=len(text),
        line_start=1,
        line_end=1,
        excerpt=text,
    )


def _claim(text: str) -> ProvenancedClaim:
    return ProvenancedClaim(
        text=text,
        provenance=ProvenanceKind.EXPLICIT,
        source_span=_span(text),
    )


def _sample_spec() -> ExpectedBehaviourSpec:
    digest = hashlib.sha256(b"spec").hexdigest()
    return ExpectedBehaviourSpec(
        spec_id="spec-ci-1",
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=(
            AtomicRequirement(
                requirement_id="REQ-001",
                title="Create customer order",
                actor=_claim("Customer"),
                preconditions=(),
                action=_claim("create an order with item_sku"),
                expected_outcomes=(_claim("Order is created"),),
                constraints=(),
                invariants=(),
                source_span=_span("create an order"),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-002",
                title="List orders",
                actor=_claim("Customer"),
                preconditions=(),
                action=_claim("list existing orders"),
                expected_outcomes=(_claim("Orders are returned"),),
                constraints=(),
                invariants=(),
                source_span=_span("list existing orders"),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-003",
                title="Export PDF invoices",
                actor=_claim("Admin"),
                preconditions=(),
                action=_claim("export billing invoices"),
                expected_outcomes=(_claim("Invoice PDF is generated"),),
                constraints=(),
                invariants=(),
                source_span=_span("export billing invoices"),
                status=RequirementStatus.CLEAR,
            ),
            AtomicRequirement(
                requirement_id="REQ-004",
                title="Cancel order",
                actor=_claim("Customer"),
                preconditions=(),
                action=_claim("cancel an order"),
                expected_outcomes=(_claim("Order is cancelled"),),
                constraints=(),
                invariants=(),
                source_span=_span("cancel an order"),
                status=RequirementStatus.CLEAR,
            ),
        ),
    )


class TestCodeIntelPipelineIntegration(unittest.TestCase):
    """End-to-end static analysis and advisory traceability integration tests."""

    def test_multifile_fastapi_project_pipeline_and_traceability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "sample_app"
            routers = pkg / "routers"
            routers.mkdir(parents=True)
            (root / ".venv").mkdir()
            (root / ".venv" / "ignored.py").write_bytes(b"x = 1\n")

            (pkg / "__init__.py").write_bytes(b"")
            (routers / "__init__.py").write_bytes(b"")
            (pkg / "schemas.py").write_bytes(
                b"from pydantic import BaseModel\n"
                b"class OrderCreate(BaseModel):\n"
                b"    item_sku: str\n"
                b"class OrderOut(BaseModel):\n"
                b"    order_id: str\n"
            )
            (routers / "orders.py").write_bytes(
                b"from fastapi import APIRouter\n"
                b"from ..schemas import OrderCreate, OrderOut\n"
                b"router = APIRouter(prefix='/orders')\n"
                b"\n"
                b"@router.post('', response_model=OrderOut, status_code=201)\n"
                b"def create_order(payload: OrderCreate):\n"
                b"    return {'order_id': '1'}\n"
                b"\n"
                b"@router.get('')\n"
                b"def list_orders():\n"
                b"    return []\n"
            )
            (pkg / "main.py").write_bytes(
                b"raise RuntimeError('CANDIDATE_CODE_MUST_NEVER_EXECUTE')\n"
                b"from fastapi import FastAPI\n"
                b"from .routers.orders import router as orders_router\n"
                b"app = FastAPI()\n"
                b"app.include_router(orders_router, prefix='/api')\n"
                b"\n"
                b"@app.get('/health')\n"
                b"def health():\n"
                b"    return {'status': 'ok'}\n"
                b"\n"
                b"@unconfirmed.get('/misleading')\n"
                b"def misleading():\n"
                b"    return {}\n"
            )
            (pkg / "broken.py").write_bytes(b"def bad(:\n    pass\n")
            (pkg / "binary.py").write_bytes(b"\x00\x01\x02")

            spec = _sample_spec()
            res1 = analyze_codebase_with_traceability(root, spec=spec)
            res2 = analyze_codebase_with_traceability(root, spec=spec)

            # Deterministic output across repeated runs
            self.assertEqual(res1, res2)

            ev = res1.evidence
            self.assertFalse(ev.truncated)
            self.assertTrue(ev.snapshot_consistent)

            # Ignored .venv not scanned; broken.py & binary.py preserved in issues
            scanned_paths = {f.relative_path for f in ev.files}
            self.assertNotIn(".venv/ignored.py", scanned_paths)
            self.assertIn("sample_app/main.py", scanned_paths)
            issue_codes = {i.relative_path: i.code for i in ev.issues}
            self.assertEqual(issue_codes["sample_app/broken.py"], "SYNTAX_ERROR")
            self.assertEqual(issue_codes["sample_app/binary.py"], "BINARY_FILE")

            # Imports, schemas, routes, and UNKNOWN decorator preserved
            self.assertTrue(any(d.is_internal for d in ev.dependencies))
            self.assertEqual({s.name for s in ev.schemas}, {"OrderCreate", "OrderOut"})

            by_handler = {r.handler_qualified_name: r for r in ev.routes}
            self.assertEqual(by_handler["sample_app.routers.orders.create_order"].path, "/api/orders")
            self.assertEqual(
                by_handler["sample_app.routers.orders.create_order"].origin,
                EvidenceOrigin.INFERRED_RELATIONSHIP,
            )
            self.assertEqual(by_handler["sample_app.routers.orders.list_orders"].path, "/api/orders")
            self.assertEqual(by_handler["sample_app.main.health"].framework, FrameworkKind.FASTAPI)
            self.assertEqual(by_handler["sample_app.main.misleading"].framework, FrameworkKind.UNKNOWN)

            # Traceability assertions
            links = res1.traceability_links
            self.assertTrue(all(lnk.origin is EvidenceOrigin.INFERRED_RELATIONSHIP for lnk in links))
            by_req: dict[str, list[object]] = {}
            for lnk in links:
                by_req.setdefault(lnk.requirement_id, []).append(lnk)

            req1_routes = [
                lnk for lnk in by_req["REQ-001"] if lnk.target_kind == "route"
            ]
            self.assertTrue(
                any(
                    "create_order" in lnk.target_id and lnk.match_strength is MatchStrength.STRONG
                    for lnk in req1_routes
                )
            )
            req2_routes = [
                lnk for lnk in by_req["REQ-002"] if lnk.target_kind == "route"
            ]
            self.assertTrue(
                any(
                    "list_orders" in lnk.target_id and lnk.match_strength is MatchStrength.MODERATE
                    for lnk in req2_routes
                )
            )
            # Unmatched REQ-003 has zero links (never marked missing)
            self.assertNotIn("REQ-003", by_req)
            # Multiple requirements (REQ-001, REQ-002, REQ-004) can link to order evidence
            self.assertIn("REQ-004", by_req)

    def test_empty_project_truncated_scan_and_optional_spec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty_res = analyze_codebase_with_traceability(root, spec=None)
            self.assertEqual(empty_res.evidence.files, ())
            self.assertEqual(empty_res.evidence.routes, ())
            self.assertEqual(empty_res.traceability_links, ())
            self.assertFalse(empty_res.evidence.truncated)

            # Add 3 Python files and scan with max_files=2 -> truncated=True
            for name in ("a.py", "b.py", "c.py"):
                (root / name).write_bytes(b"x = 1\n")
            trunc_ev = analyze_codebase(root, limits=ScannerLimits(max_files=2))
            self.assertTrue(trunc_ev.truncated)
            self.assertEqual(len(trunc_ev.files), 2)
            self.assertTrue(any(i.code == "MAX_FILES_EXCEEDED" for i in trunc_ev.issues))

            # Truncated scan with traceability preserves truncated=True & immutability
            spec = _sample_spec()
            trunc_res = analyze_codebase_with_traceability(
                root, spec=spec, limits=ScannerLimits(max_files=2)
            )
            self.assertTrue(trunc_res.evidence.truncated)
            with self.assertRaises(FrozenInstanceError):
                trunc_res.traceability_links = ()  # type: ignore[misc]

            # Inconsistent snapshot (fstat mtime mismatch) preserves snapshot_consistent=False
            real_fstat = os.fstat

            def _mutated_fstat(fd: int) -> os.stat_result:
                st = real_fstat(fd)
                return SimpleNamespace(  # type: ignore[return-value]
                    st_mode=st.st_mode,
                    st_dev=st.st_dev,
                    st_ino=st.st_ino,
                    st_size=st.st_size,
                    st_mtime_ns=st.st_mtime_ns + 100,
                )

            with patch("featureguard.code_intel.scanner.os.fstat", side_effect=_mutated_fstat):
                inc_res = analyze_codebase_with_traceability(root, spec=spec)
            self.assertFalse(inc_res.evidence.snapshot_consistent)
            self.assertTrue(
                any(i.code == "FILE_MODIFIED_DURING_SCAN" for i in inc_res.evidence.issues)
            )


if __name__ == "__main__":
    unittest.main()
