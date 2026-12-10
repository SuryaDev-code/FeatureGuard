"""Unit tests for minimum domain contracts in featureguard.models."""

from datetime import datetime, timezone
from enum import Enum
import unittest

from featureguard.models import (
    ExecutionTrace,
    RunStatus,
    StepObservation,
    TestSequence,
    TestStep,
    VerificationRun,
)


class TestRunStatus(unittest.TestCase):
    """Tests for RunStatus enum."""

    def test_enum_members_and_values(self) -> None:
        self.assertTrue(issubclass(RunStatus, Enum))
        self.assertEqual(RunStatus.PENDING, "pending")
        self.assertEqual(RunStatus.RUNNING, "running")
        self.assertEqual(RunStatus.COMPLETED, "completed")
        self.assertEqual(RunStatus.FAILED, "failed")
        self.assertEqual(
            [status.name for status in RunStatus],
            ["PENDING", "RUNNING", "COMPLETED", "FAILED"],
        )


class TestVerificationRun(unittest.TestCase):
    """Tests for VerificationRun dataclass."""

    def test_defaults_and_optional_fields(self) -> None:
        run = VerificationRun(
            run_id="run-001",
            target_base_url="http://127.0.0.1:8000",
        )
        self.assertEqual(run.run_id, "run-001")
        self.assertEqual(run.target_base_url, "http://127.0.0.1:8000")
        self.assertIs(run.status, RunStatus.PENDING)
        self.assertIsInstance(run.created_at, datetime)
        self.assertEqual(run.created_at.tzinfo, timezone.utc)
        self.assertIsNone(run.error)

    def test_explicit_fields(self) -> None:
        timestamp = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
        run = VerificationRun(
            run_id="run-002",
            target_base_url="http://localhost:9000",
            status=RunStatus.FAILED,
            created_at=timestamp,
            error="Connection refused",
        )
        self.assertIs(run.status, RunStatus.FAILED)
        self.assertEqual(run.created_at, timestamp)
        self.assertEqual(run.error, "Connection refused")


class TestStepAndSequence(unittest.TestCase):
    """Tests for TestStep and TestSequence dataclasses."""

    def test_step_defaults_and_independent_mutables(self) -> None:
        step_a = TestStep(step_id="s1", method="GET", path="/health")
        step_b = TestStep(step_id="s2", method="POST", path="/items")

        self.assertEqual(step_a.headers, {})
        self.assertIsNone(step_a.body)
        self.assertEqual(step_a.extract_vars, {})
        self.assertEqual(step_a.expected_status, 200)

        step_a.headers["Authorization"] = "Bearer token"
        step_a.extract_vars["item_id"] = "$.id"

        self.assertEqual(step_b.headers, {})
        self.assertEqual(step_b.extract_vars, {})

    def test_sequence_preserves_step_order_and_independent_lists(self) -> None:
        step_1 = TestStep(step_id="s1", method="POST", path="/items", expected_status=201)
        step_2 = TestStep(step_id="s2", method="GET", path="/items/1", expected_status=200)

        seq_a = TestSequence(sequence_id="seq-1", name="Create and fetch", steps=[step_1, step_2])
        seq_b = TestSequence(sequence_id="seq-2", name="Empty sequence")

        self.assertEqual([s.step_id for s in seq_a.steps], ["s1", "s2"])
        self.assertEqual(seq_b.steps, [])

        seq_b.steps.append(step_1)
        self.assertEqual(len(seq_a.steps), 2)
        self.assertEqual(len(seq_b.steps), 1)


class TestObservationAndTrace(unittest.TestCase):
    """Tests for StepObservation and ExecutionTrace dataclasses."""

    def test_observation_defaults_and_independent_mutables(self) -> None:
        obs_a = StepObservation(step_id="s1", request_summary="GET /health")
        obs_b = StepObservation(
            step_id="s2",
            request_summary="POST /items",
            status_code=500,
            response_body={"detail": "Internal error"},
            latency_ms=14.5,
            extracted_vars={"trace_id": "abc"},
            error="Unexpected status 500",
        )

        self.assertIsNone(obs_a.status_code)
        self.assertIsNone(obs_a.response_body)
        self.assertEqual(obs_a.latency_ms, 0.0)
        self.assertEqual(obs_a.extracted_vars, {})
        self.assertIsNone(obs_a.error)
        self.assertIsNone(obs_a.status_matched)

        obs_a.extracted_vars["x"] = 1
        self.assertNotIn("x", obs_b.extracted_vars)
        self.assertEqual(obs_b.status_code, 500)
        self.assertEqual(obs_b.latency_ms, 14.5)
        self.assertEqual(obs_b.error, "Unexpected status 500")

    def test_observation_status_matched_explicit(self) -> None:
        obs = StepObservation(
            step_id="s1",
            request_summary="GET /health",
            status_code=200,
            status_matched=True,
        )
        self.assertTrue(obs.status_matched)

    def test_execution_trace_preserves_order_and_independent_lists(self) -> None:
        obs_1 = StepObservation(step_id="s1", request_summary="POST /items", status_code=201)
        obs_2 = StepObservation(step_id="s2", request_summary="GET /items/1", status_code=200)

        trace_a = ExecutionTrace(sequence_id="seq-1", observations=[obs_1, obs_2])
        trace_b = ExecutionTrace(sequence_id="seq-2")

        self.assertEqual([o.step_id for o in trace_a.observations], ["s1", "s2"])
        self.assertEqual(trace_b.observations, [])
        self.assertFalse(trace_a.aborted)
        self.assertIsNone(trace_a.abort_reason)

        trace_b.observations.append(obs_1)
        self.assertEqual(len(trace_a.observations), 2)
        self.assertEqual(len(trace_b.observations), 1)

    def test_execution_trace_aborted_explicit(self) -> None:
        trace = ExecutionTrace(
            sequence_id="seq-3",
            aborted=True,
            abort_reason="Connection refused",
        )
        self.assertTrue(trace.aborted)
        self.assertEqual(trace.abort_reason, "Connection refused")


if __name__ == "__main__":
    unittest.main()
