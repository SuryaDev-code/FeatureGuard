"""Unit tests for minimal FastAPI application initialization."""

import unittest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from featureguard.api.app import app


class TestAPIAppInitialization(unittest.TestCase):
    """Tests for FeatureGuard FastAPI app metadata and initialization."""

    def test_app_is_fastapi_instance(self) -> None:
        self.assertIsInstance(app, FastAPI)

    def test_app_metadata_matches_project(self) -> None:
        self.assertEqual(app.title, "FeatureGuard")
        self.assertEqual(app.version, "0.2.0rc1")
        self.assertIn("FeatureGuard", app.description)


class TestHealthEndpoint(unittest.TestCase):
    """Tests for the GET /health liveness endpoint."""

    def test_health_returns_ok(self) -> None:
        client = TestClient(app)
        response = client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    def test_health_in_openapi_schema(self) -> None:
        schema = app.openapi()
        self.assertIn("/health", schema["paths"])
        self.assertIn("get", schema["paths"]["/health"])


if __name__ == "__main__":
    unittest.main()
