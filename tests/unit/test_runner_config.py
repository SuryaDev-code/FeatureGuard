"""Unit tests for RunnerLimits configuration."""

from dataclasses import FrozenInstanceError
import math
import unittest

from featureguard.runner import RunnerLimits


class TestRunnerLimits(unittest.TestCase):
    """Tests for RunnerLimits defaults, immutability, and validation."""

    def test_defaults_and_immutability(self) -> None:
        limits = RunnerLimits()
        self.assertEqual(limits.max_steps_per_sequence, 50)
        self.assertEqual(limits.request_timeout_s, 10.0)
        self.assertEqual(limits.total_timeout_s, 60.0)
        self.assertEqual(limits.max_response_bytes, 1_048_576)
        self.assertEqual(limits.max_response_header_bytes, 16_384)

        with self.assertRaises(FrozenInstanceError):
            limits.max_steps_per_sequence = 10  # type: ignore[misc]

    def test_invalid_limits_rejected(self) -> None:
        invalid_kwargs = [
            {"max_steps_per_sequence": 0},
            {"max_steps_per_sequence": True},
            {"request_timeout_s": 0.0},
            {"request_timeout_s": -1.0},
            {"request_timeout_s": math.nan},
            {"request_timeout_s": 20.0, "total_timeout_s": 10.0},
            {"max_response_bytes": 0},
            {"max_response_header_bytes": -5},
        ]
        for kwargs in invalid_kwargs:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    RunnerLimits(**kwargs)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
