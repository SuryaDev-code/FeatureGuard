"""Unit tests for static FastAPI, Flask, and UNKNOWN framework route recognition."""

from pathlib import Path
import tempfile
import unittest

from featureguard.code_intel import (
    EvidenceOrigin,
    FrameworkKind,
    extract_ast_evidence,
    extract_framework_routes,
    scan_project,
)


class TestFrameworkRouteRecognizer(unittest.TestCase):
    """Tests for import/constructor-verified FastAPI & Flask route recognition."""

    def test_fastapi_app_and_single_hop_router_prefix_composition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "app"
            pkg.mkdir()
            (pkg / "__init__.py").write_bytes(b"")
            (pkg / "schemas.py").write_bytes(
                b"from pydantic import BaseModel\n"
                b"class OrderIn(BaseModel):\n"
                b"    item: str\n"
                b"class OrderOut(BaseModel):\n"
                b"    id: str\n"
            )
            (pkg / "orders.py").write_bytes(
                b"from fastapi import APIRouter\n"
                b"from .schemas import OrderIn, OrderOut\n"
                b"router = APIRouter(prefix='/orders')\n"
                b"@router.post('', response_model=OrderOut, status_code=201)\n"
                b"async def create_order(payload: OrderIn):\n"
                b"    return {'id': '1'}\n"
            )
            (pkg / "main.py").write_bytes(
                b"from fastapi import FastAPI\n"
                b"from .orders import router as orders_router\n"
                b"app = FastAPI()\n"
                b"app.include_router(orders_router, prefix='/api')\n"
                b"@app.get('/health')\n"
                b"def health():\n"
                b"    return {'status': 'ok'}\n"
            )

            ext = extract_ast_evidence(scan_project(root))
            routes_res = extract_framework_routes(ext)
            by_handler = {r.handler_qualified_name: r for r in routes_res.routes}

            health = by_handler["app.main.health"]
            self.assertEqual(health.framework, FrameworkKind.FASTAPI)
            self.assertEqual(health.http_method, "GET")
            self.assertEqual(health.path, "/health")
            self.assertEqual(health.origin, EvidenceOrigin.OBSERVED_FACT)

            create = by_handler["app.orders.create_order"]
            self.assertEqual(create.framework, FrameworkKind.FASTAPI)
            self.assertEqual(create.http_method, "POST")
            self.assertEqual(create.path, "/api/orders")
            self.assertEqual(create.origin, EvidenceOrigin.INFERRED_RELATIONSHIP)
            self.assertEqual(create.request_schema_names, ("OrderIn",))
            self.assertEqual(create.response_schema_name, "OrderOut")
            self.assertEqual(create.status_code_hint, 201)

    def test_flask_app_and_blueprint_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "flask_app.py").write_bytes(
                b"from flask import Flask, Blueprint\n"
                b"app = Flask(__name__)\n"
                b"bp = Blueprint('users', __name__, url_prefix='/users')\n"
                b"@app.route('/ping', methods=['GET', 'HEAD'])\n"
                b"def ping():\n"
                b"    return 'pong'\n"
                b"@bp.post('/create')\n"
                b"def create_user():\n"
                b"    return 'ok'\n"
                b"app.register_blueprint(bp, url_prefix='/v1')\n"
            )

            ext = extract_ast_evidence(scan_project(root))
            routes_res = extract_framework_routes(ext)
            routes = {(r.handler_qualified_name, r.http_method, r.path, r.framework) for r in routes_res.routes}
            self.assertIn(("flask_app.ping", "GET", "/ping", FrameworkKind.FLASK), routes)
            self.assertIn(("flask_app.ping", "HEAD", "/ping", FrameworkKind.FLASK), routes)
            self.assertIn(("flask_app.create_user", "POST", "/v1/users/create", FrameworkKind.FLASK), routes)

    def test_unconfirmed_decorators_and_dynamic_routes_stay_unknown_or_conservative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ambiguous.py").write_bytes(
                b"from fastapi import FastAPI\n"
                b"app = FastAPI()\n"
                b"custom_obj = object()\n"
                b"cache = {}\n"
                b"\n"
                b"@custom_obj.get('/items')\n"
                b"def unconfirmed_route():\n"
                b"    return []\n"
                b"\n"
                b"@cache.get('non_url_key')\n"
                b"def not_a_route():\n"
                b"    return None\n"
                b"\n"
                b"dyn = '/dynamic'\n"
                b"@app.get(dyn)\n"
                b"def dynamic_route():\n"
                b"    return {}\n"
            )

            ext = extract_ast_evidence(scan_project(root))
            routes_res = extract_framework_routes(ext)
            by_handler = {r.handler_qualified_name: r for r in routes_res.routes}

            self.assertNotIn("ambiguous.not_a_route", by_handler)
            self.assertEqual(by_handler["ambiguous.unconfirmed_route"].framework, FrameworkKind.UNKNOWN)
            self.assertEqual(by_handler["ambiguous.unconfirmed_route"].origin, EvidenceOrigin.INFERRED_RELATIONSHIP)
            self.assertEqual(by_handler["ambiguous.dynamic_route"].framework, FrameworkKind.FASTAPI)
            self.assertEqual(by_handler["ambiguous.dynamic_route"].path, "<dynamic>")
            self.assertEqual(by_handler["ambiguous.dynamic_route"].origin, EvidenceOrigin.INFERRED_RELATIONSHIP)

    def test_dynamic_router_prefix_multihop_and_ambiguous_includes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "svc"
            pkg.mkdir()
            (pkg / "__init__.py").write_bytes(b"")
            (pkg / "dyn_router.py").write_bytes(
                b"from fastapi import APIRouter\n"
                b"p = '/dyn'\n"
                b"r = APIRouter(prefix=p)\n"
                b"@r.get('/items')\n"
                b"def get_dyn():\n"
                b"    return []\n"
            )
            (pkg / "leaf.py").write_bytes(
                b"from fastapi import APIRouter\n"
                b"leaf_router = APIRouter(prefix='/leaf')\n"
                b"@leaf_router.get('/ping')\n"
                b"def leaf_ping():\n"
                b"    return 'ok'\n"
            )
            (pkg / "reexport.py").write_bytes(
                b"from .leaf import leaf_router\n"
            )
            (pkg / "multi.py").write_bytes(
                b"from fastapi import APIRouter\n"
                b"multi_router = APIRouter(prefix='/m')\n"
                b"@multi_router.get('/x')\n"
                b"def multi_x():\n"
                b"    return 'ok'\n"
            )
            (pkg / "app_main.py").write_bytes(
                b"from fastapi import FastAPI\n"
                b"from .reexport import leaf_router\n"
                b"from .multi import multi_router\n"
                b"app = FastAPI()\n"
                b"app.include_router(leaf_router, prefix='/ignored_multihop')\n"
                b"app.include_router(multi_router, prefix='/v1')\n"
                b"app.include_router(multi_router, prefix='/v2')\n"
            )
            (pkg / "no_framework.py").write_bytes(
                b"@app.get('/looks_like_fastapi')\n"
                b"def fake_route():\n"
                b"    return {}\n"
            )

            ext = extract_ast_evidence(scan_project(root))
            routes_res = extract_framework_routes(ext)
            by_handler = {r.handler_qualified_name: r for r in routes_res.routes}

            # Dynamic router prefix must yield '<dynamic>', never partial '/items'
            self.assertEqual(by_handler["svc.dyn_router.get_dyn"].path, "<dynamic>")
            self.assertEqual(by_handler["svc.dyn_router.get_dyn"].origin, EvidenceOrigin.INFERRED_RELATIONSHIP)

            # Two-hop re-export must NOT compose '/ignored_multihop'
            self.assertEqual(by_handler["svc.leaf.leaf_ping"].path, "/leaf/ping")

            # Multiple conflicting includes -> '<dynamic>'
            self.assertEqual(by_handler["svc.multi.multi_x"].path, "<dynamic>")

            # Decorator without FastAPI/Flask import -> UNKNOWN
            self.assertEqual(by_handler["svc.no_framework.fake_route"].framework, FrameworkKind.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
