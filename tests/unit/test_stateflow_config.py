"""Unit tests for StateFlowLimits configuration."""

from dataclasses import FrozenInstanceError
import unittest

from featureguard.stateflow import StateFlowLimits


class TestStateFlowLimits(unittest.TestCase):
    """Tests for StateFlowLimits defaults, validation, and immutability."""

    def test_defaults_and_immutability(self) -> None:
        limits = StateFlowLimits()
        self.assertEqual(limits.max_transitions_per_scenario, 8)
        self.assertEqual(limits.max_scenarios, 25)
        self.assertEqual(limits.max_entities, 32)
        self.assertEqual(limits.max_state_variables, 128)
        self.assertEqual(limits.max_transitions, 64)
        self.assertEqual(limits.max_dependencies, 256)
        self.assertEqual(limits.max_graph_depth, 5)
        self.assertEqual(limits.max_variants_per_requirement, 4)
        self.assertEqual(limits.max_json_depth, 16)
        self.assertEqual(limits.max_json_collection_size, 256)
        self.assertEqual(limits.max_enrichment_prompt_chars, 32_000)
        self.assertEqual(limits.max_enrichment_retries, 1)
        with self.assertRaises(FrozenInstanceError):
            limits.max_scenarios = 10  # type: ignore[misc]

    def test_invalid_limits_rejected(self) -> None:
        fields = (
            "max_transitions_per_scenario",
            "max_scenarios",
            "max_entities",
            "max_state_variables",
            "max_transitions",
            "max_dependencies",
            "max_graph_depth",
            "max_variants_per_requirement",
            "max_json_depth",
            "max_json_collection_size",
            "max_enrichment_prompt_chars",
        )
        for field_name in fields:
            for bad_val in (0, -1, True, False, "5", 1.5):
                with self.assertRaises(ValueError):
                    StateFlowLimits(**{field_name: bad_val})  # type: ignore[arg-type]

        for bad_retry in (-1, 2, True, False, "1"):
            with self.assertRaises(ValueError):
                StateFlowLimits(max_enrichment_retries=bad_retry)  # type: ignore[arg-type]
        self.assertEqual(StateFlowLimits(max_enrichment_retries=0).max_enrichment_retries, 0)


if __name__ == "__main__":
    unittest.main()
