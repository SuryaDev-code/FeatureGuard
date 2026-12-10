"""Unit tests for Code Intelligence configuration and immutable domain models."""

from dataclasses import FrozenInstanceError
import hashlib
import unittest

from featureguard.code_intel import (
    CodeEvidence,
    CodeLocation,
    DependencyEdge,
    DependencyKind,
    EvidenceOrigin,
    FieldRequiredness,
    FileRecord,
    FrameworkKind,
    MatchStrength,
    RouteEvidence,
    ScanIssue,
    ScanIssueSeverity,
    ScannerLimits,
    SchemaEvidence,
    SchemaField,
    SymbolEvidence,
    SymbolKind,
    TraceabilityLink,
)


def _sha(data: bytes = b"sample") -> str:
    return hashlib.sha256(data).hexdigest()


def _loc() -> CodeLocation:
    return CodeLocation(
        relative_path="app/main.py",
        file_sha256=_sha(),
        line_start=1,
        line_end=1,
        char_col_start=0,
        char_col_end=10,
        utf8_col_start=0,
        utf8_col_end=10,
        excerpt="def ping()",
    )


class TestScannerLimits(unittest.TestCase):
    """Tests for ScannerLimits defaults, validation, and immutability."""

    def test_defaults_and_immutability(self) -> None:
        limits = ScannerLimits()
        self.assertEqual(limits.max_files, 500)
        self.assertEqual(limits.max_file_bytes, 256 * 1024)
        self.assertEqual(limits.max_total_bytes, 8 * 1024 * 1024)
        self.assertEqual(limits.max_depth, 12)
        self.assertEqual(limits.max_ast_nodes, 20_000)
        self.assertEqual(limits.max_ast_depth, 128)
        self.assertEqual(limits.max_format_chars, 200)
        self.assertEqual(limits.max_excerpt_chars, 300)
        self.assertIn(".git", limits.ignored_dirs)
        self.assertIn(".venv", limits.ignored_dirs)
        with self.assertRaises(FrozenInstanceError):
            limits.max_files = 10  # type: ignore[misc]

    def test_invalid_limits_rejected(self) -> None:
        for bad_val in (0, -1, True, "10"):
            with self.assertRaises(ValueError):
                ScannerLimits(max_files=bad_val)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ScannerLimits(max_depth=-1)
        with self.assertRaises(ValueError):
            ScannerLimits(max_depth=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ScannerLimits(ignored_dirs=[".git"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ScannerLimits(ignored_dirs=frozenset({""}))


class TestCodeIntelModels(unittest.TestCase):
    """Tests for Code Intelligence frozen dataclasses, enums, and nested immutability."""

    def test_code_location_and_enums(self) -> None:
        loc = _loc()
        self.assertEqual(loc.char_col_start, 0)
        self.assertEqual(loc.utf8_col_end, 10)
        with self.assertRaises(FrozenInstanceError):
            loc.excerpt = "changed"  # type: ignore[misc]
        with self.assertRaises(ValueError):
            CodeLocation(
                relative_path="app/main.py",
                file_sha256="bad",
                line_start=1,
                line_end=1,
                char_col_start=0,
                char_col_end=1,
                utf8_col_start=0,
                utf8_col_end=1,
                excerpt="x",
            )
        with self.assertRaises(ValueError):
            CodeLocation(
                relative_path="app/main.py",
                file_sha256=_sha(),
                line_start=2,
                line_end=1,
                char_col_start=0,
                char_col_end=1,
                utf8_col_start=0,
                utf8_col_end=1,
                excerpt="x",
            )

    def test_models_enforce_tuples_and_immutability(self) -> None:
        loc = _loc()
        sym = SymbolEvidence(
            symbol_id="sym-1",
            module_name="app.main",
            name="ping",
            qualified_name="app.main.ping",
            kind=SymbolKind.FUNCTION,
            signature="() -> dict",
            location=loc,
            decorators=("app.get('/ping')",),
        )
        schema = SchemaEvidence(
            schema_id="sch-1",
            name="Item",
            base_classes=("BaseModel",),
            fields=(
                SchemaField(
                    name="id",
                    type_annotation="int",
                    requiredness=FieldRequiredness.REQUIRED,
                ),
            ),
            location=loc,
        )
        route = RouteEvidence(
            route_id="rt-1",
            framework=FrameworkKind.FASTAPI,
            http_method="GET",
            path="/ping",
            handler_qualified_name="app.main.ping",
            location=loc,
        )
        edge = DependencyEdge(
            source_module="app.main",
            target_module="fastapi",
            imported_names=("FastAPI",),
            is_internal=False,
            location=loc,
            kind=DependencyKind.IMPORT,
        )
        issue = ScanIssue(
            relative_path="app/bad.py",
            code="SYNTAX_ERROR",
            severity=ScanIssueSeverity.ERROR,
            message="SyntaxError",
        )
        evidence = CodeEvidence(
            root_label="sample_app",
            files=(FileRecord("app/main.py", _sha(), 12, 1),),
            symbols=(sym,),
            schemas=(schema,),
            routes=(route,),
            dependencies=(edge,),
            issues=(issue,),
        )
        self.assertEqual(evidence.root_label, "sample_app")
        with self.assertRaises(FrozenInstanceError):
            evidence.truncated = True  # type: ignore[misc]
        with self.assertRaises(ValueError):
            CodeEvidence(root_label="sample", files=[])  # type: ignore[arg-type]

    def test_traceability_link_requires_inferred_origin(self) -> None:
        link = TraceabilityLink(
            requirement_id="REQ-001",
            target_kind="route",
            target_id="rt-1",
            match_strength=MatchStrength.STRONG,
            match_reasons=("path_token:ping",),
        )
        self.assertEqual(link.origin, EvidenceOrigin.INFERRED_RELATIONSHIP)
        with self.assertRaises(ValueError):
            TraceabilityLink(
                requirement_id="REQ-001",
                target_kind="route",
                target_id="rt-1",
                match_strength=MatchStrength.STRONG,
                match_reasons=("path_token:ping",),
                origin=EvidenceOrigin.OBSERVED_FACT,
            )


if __name__ == "__main__":
    unittest.main()
