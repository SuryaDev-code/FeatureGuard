"""Integration tests for M8.1 project workspace persistence across restarts."""

from pathlib import Path
import tempfile
import unittest

from featureguard.project import (
    ArtifactCategory,
    ProjectConfig,
    artifact_exists,
    create_project,
    get_project_info,
    list_artifacts,
    load_artifact,
    open_project,
    save_artifact,
    validate_project,
)


class TestProjectLifecycleIntegration(unittest.TestCase):
    def test_workspace_persistence_and_category_isolation_across_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "Workspace"
            cfg = ProjectConfig(
                project_name="OrderService",
                default_model="qwen2.5-coder:7b",
                target_base_url="http://127.0.0.1:8000",
            )
            handle = create_project(root, "OrderService", config=cfg)
            save_artifact(
                handle.root_path,
                ArtifactCategory.REQUIREMENTS,
                "spec_v1",
                {"spec_id": "SPEC-1", "requirements": ["REQ-001"]},
            )
            save_artifact(
                handle.root_path,
                ArtifactCategory.MODELS,
                "cand_v1",
                {"candidate_id": "CAND-1", "version": 1},
            )
            save_artifact(
                handle.root_path,
                ArtifactCategory.RUNS,
                "WF-123",
                {"workflow_id": "WF-123", "overall_verdict": "pass"},
            )

            # Simulate fresh reopen
            reloaded = open_project(root)
            info = get_project_info(reloaded)
            self.assertEqual(info.project_id, handle.metadata.project_id)
            self.assertEqual(info.target_base_url, "http://127.0.0.1:8000")
            self.assertTrue(validate_project(root).is_valid)

            # Category isolation
            self.assertTrue(artifact_exists(reloaded.root_path, ArtifactCategory.REQUIREMENTS, "spec_v1"))
            self.assertFalse(artifact_exists(reloaded.root_path, ArtifactCategory.MODELS, "spec_v1"))
            self.assertEqual(
                [a.name for a in list_artifacts(reloaded.root_path, ArtifactCategory.MODELS)],
                ["cand_v1"],
            )
            self.assertEqual(
                load_artifact(reloaded.root_path, ArtifactCategory.RUNS, "WF-123")["overall_verdict"],
                "pass",
            )


if __name__ == "__main__":
    unittest.main()
