"""Unit tests for M9.1 packaging metadata and version consistency."""

from pathlib import Path
import tomllib
import unittest

import featureguard


class TestPackagingMetadata(unittest.TestCase):
    def test_version_matches_pyproject_and_no_license_declared(self) -> None:
        root = Path(__file__).resolve().parents[2]
        data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        project = data["project"]

        self.assertEqual(featureguard.__version__, project["version"])
        self.assertIn("__version__", featureguard.__all__)
        self.assertNotIn("license", project)
        self.assertNotIn("authors", project)
        for clf in project.get("classifiers", []):
            self.assertFalse(clf.startswith("License ::"), f"Unexpected license classifier: {clf}")

    def test_all_expected_packages_importable(self) -> None:
        import featureguard.cli
        import featureguard.code_intel
        import featureguard.explainer
        import featureguard.llm
        import featureguard.oracle
        import featureguard.project
        import featureguard.requirements
        import featureguard.runner
        import featureguard.services
        import featureguard.stateflow

        self.assertTrue(callable(featureguard.cli.main))
        self.assertTrue(callable(featureguard.run_verification_workflow))


if __name__ == "__main__":
    unittest.main()
