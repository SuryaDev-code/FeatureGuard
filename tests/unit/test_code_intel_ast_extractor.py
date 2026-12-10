"""Unit tests for pure static AST extraction, Unicode offsets, limits, and Pydantic schemas."""

from pathlib import Path
import tempfile
import unittest

from featureguard.code_intel import (
    DependencyKind,
    FieldRequiredness,
    ScannerLimits,
    SymbolKind,
    extract_ast_evidence,
    scan_project,
)


class TestASTExtractor(unittest.TestCase):
    """Tests for static AST symbol, import, schema, limit, and location extraction."""

    def test_symbols_imports_and_non_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "app"
            pkg.mkdir()
            (pkg / "__init__.py").write_bytes(b"")
            (pkg / "helpers.py").write_bytes(b"def helper(x: int) -> int:\n    return x\n")
            (pkg / "main.py").write_bytes(
                b"raise RuntimeError('MUST_NEVER_EXECUTE')\n"
                b"import json\n"
                b"from .helpers import helper\n"
                b"\n"
                b"class Service:\n"
                b"    async def run(self, name: str) -> bool:\n"
                b"        return True\n"
            )

            scan_res = scan_project(root)
            ext = extract_ast_evidence(scan_res)

            sym_by_qual = {s.qualified_name: s for s in ext.symbols}
            self.assertEqual(sym_by_qual["app.helpers.helper"].kind, SymbolKind.FUNCTION)
            self.assertEqual(sym_by_qual["app.main.Service"].kind, SymbolKind.CLASS)
            self.assertEqual(sym_by_qual["app.main.Service.run"].kind, SymbolKind.ASYNC_METHOD)

            deps = {(d.source_module, d.target_module, d.is_internal) for d in ext.dependencies}
            self.assertIn(("app.main", "json", False), deps)
            self.assertIn(("app.main", "app.helpers", True), deps)
            self.assertTrue(all(d.kind is DependencyKind.IMPORT for d in ext.dependencies))

    def test_unicode_source_locations_utf8_and_char_offsets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Non-ASCII comment before function? On separate line or inline:
            # Put non-ASCII string/comment before semicolon + statement on the SAME line!
            # 'x = "café 🚀"; def greet() -> None: pass'
            line = 'x = "café 🚀"; import json\n'
            (root / "uni.py").write_bytes(line.encode("utf-8"))

            ext = extract_ast_evidence(scan_project(root))
            dep = next(d for d in ext.dependencies if d.target_module == "json")
            loc = dep.location
            expected_char_col = line.index("import json")
            expected_utf8_col = len(line[:expected_char_col].encode("utf-8"))
            self.assertNotEqual(expected_char_col, expected_utf8_col)
            self.assertEqual(loc.char_col_start, expected_char_col)
            self.assertEqual(loc.utf8_col_start, expected_utf8_col)
            self.assertEqual(loc.excerpt, "import json")

    def test_syntax_error_and_ast_node_depth_and_format_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "broken.py").write_bytes(b"def oops(:\n    pass\n")
            (root / "deep.py").write_bytes(b"x = " + b"[" * 25 + b"1" + b"]" * 25 + b"\n")
            (root / "long_sig.py").write_bytes(
                b"def f(a: str, b: str, c: str, d: str, e: str, g: str) -> str:\n    return a\n"
            )

            limits = ScannerLimits(
                max_ast_nodes=50,
                max_ast_depth=10,
                max_format_chars=25,
                max_excerpt_chars=30,
            )
            ext = extract_ast_evidence(scan_project(root, limits=limits), limits=limits)
            issues_by_file = {i.relative_path: i.code for i in ext.issues}
            self.assertEqual(issues_by_file["broken.py"], "SYNTAX_ERROR")
            self.assertEqual(issues_by_file["deep.py"], "AST_LIMIT_EXCEEDED")

            f_sym = next(s for s in ext.symbols if s.name == "f")
            self.assertLessEqual(len(f_sym.signature), 25)
            self.assertLessEqual(len(f_sym.location.excerpt), 30)

    def test_conservative_pydantic_schema_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "schemas.py").write_bytes(
                b"from typing import Optional\n"
                b"from pydantic import BaseModel as BM, Field\n"
                b"\n"
                b"class ExternalMixin:\n"
                b"    pass\n"
                b"\n"
                b"class PlainClass:\n"
                b"    x: int\n"
                b"\n"
                b"class OrderCreate(BM):\n"
                b"    item_id: str\n"
                b"    qty: int = 1\n"
                b"    note: Optional[str]\n"
                b"    tags: list[str] = Field(default_factory=list)\n"
                b"    code: str = Field(...)\n"
                b"    alias_opt: str = Field(default='n/a')\n"
                b"\n"
                b"class MixedOrder(OrderCreate, ExternalMixin):\n"
                b"    extra: str\n"
            )

            ext = extract_ast_evidence(scan_project(root))
            schemas = {s.name: s for s in ext.schemas}
            self.assertNotIn("PlainClass", schemas)
            self.assertIn("OrderCreate", schemas)
            self.assertIn("MixedOrder", schemas)

            fields = {f.name: f for f in schemas["OrderCreate"].fields}
            self.assertEqual(fields["item_id"].requiredness, FieldRequiredness.REQUIRED)
            self.assertEqual(fields["qty"].requiredness, FieldRequiredness.OPTIONAL)
            self.assertEqual(fields["note"].requiredness, FieldRequiredness.UNDETERMINED)
            self.assertEqual(fields["tags"].requiredness, FieldRequiredness.OPTIONAL)
            self.assertTrue(fields["tags"].has_default_factory)
            self.assertEqual(fields["code"].requiredness, FieldRequiredness.REQUIRED)
            self.assertEqual(fields["alias_opt"].requiredness, FieldRequiredness.OPTIONAL)

            mixed_fields = {f.name: f for f in schemas["MixedOrder"].fields}
            self.assertEqual(mixed_fields["extra"].requiredness, FieldRequiredness.UNDETERMINED)

    def test_multiline_unicode_offsets_union_none_and_shadowed_basemodel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "pkg"
            sub = pkg / "sub"
            sub.mkdir(parents=True)
            (pkg / "__init__.py").write_bytes(b"")
            (sub / "__init__.py").write_bytes(b"")
            (pkg / "target.py").write_bytes(b"VAL = 1\n")
            (sub / "mod.py").write_bytes(
                (
                    "from ..target import VAL as V\n"
                    "from pydantic import BaseModel\n"
                    "\n"
                    "class ShadowCheck(BaseModel):\n"
                    "    maybe: str | None\n"
                    "\n"
                    "class BaseModel:\n"
                    "    pass\n"
                    "\n"
                    "class NotPydantic(BaseModel):\n"
                    "    x: int\n"
                    "\n"
                    'def multi(café: str) -> str:\n'
                    '    return café + "🚀"\n'
                ).encode("utf-8")
            )

            limits = ScannerLimits(max_excerpt_chars=18)
            ext = extract_ast_evidence(scan_project(root, limits=limits), limits=limits)

            # Relative parent import resolved to pkg.target
            rel_dep = next(d for d in ext.dependencies if d.source_module == "pkg.sub.mod" and d.target_module == "pkg.target")
            self.assertTrue(rel_dep.is_internal)
            self.assertEqual(rel_dep.imported_names, ("VAL",))

            # Shadowed BaseModel must not emit SchemaEvidence for NotPydantic
            schema_names = {s.name for s in ext.schemas}
            self.assertIn("ShadowCheck", schema_names)
            self.assertNotIn("NotPydantic", schema_names)

            # str | None without default -> UNDETERMINED
            shadow_fields = {f.name: f for f in next(s for s in ext.schemas if s.name == "ShadowCheck").fields}
            self.assertEqual(shadow_fields["maybe"].requiredness, FieldRequiredness.UNDETERMINED)

            # Multi-line non-ASCII function node: start/end lines & char vs utf8 end columns
            multi_sym = next(s for s in ext.symbols if s.name == "multi")
            self.assertLess(multi_sym.location.line_start, multi_sym.location.line_end)
            self.assertNotEqual(multi_sym.location.char_col_end, multi_sym.location.utf8_col_end)
            self.assertLessEqual(len(multi_sym.location.excerpt), 18)


if __name__ == "__main__":
    unittest.main()
