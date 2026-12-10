"""Unit tests for application configuration in featureguard.config."""

from dataclasses import FrozenInstanceError
import os
import unittest
from unittest.mock import patch

from featureguard.config import Environment, LogLevel, Settings


class TestSettingsDefaultsAndImmutability(unittest.TestCase):
    """Tests for default configuration and immutability."""

    def test_default_settings(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            settings = Settings.from_env()

        self.assertEqual(settings.app_name, "FeatureGuard")
        self.assertIs(settings.environment, Environment.DEVELOPMENT)
        self.assertIs(settings.log_level, LogLevel.INFO)

    def test_settings_is_immutable(self) -> None:
        settings = Settings()
        with self.assertRaises(FrozenInstanceError):
            settings.app_name = "Other"  # type: ignore[misc]


class TestSettingsEnvOverrides(unittest.TestCase):
    """Tests for FEATUREGUARD_ environment-variable overrides."""

    def test_env_overrides_case_insensitive(self) -> None:
        env_vars = {
            "FEATUREGUARD_APP_NAME": "  FeatureGuard-CI  ",
            "FEATUREGUARD_ENVIRONMENT": "PRODUCTION",
            "FEATUREGUARD_LOG_LEVEL": "debug",
        }
        with patch.dict(os.environ, env_vars, clear=True):
            settings = Settings.from_env()

        self.assertEqual(settings.app_name, "FeatureGuard-CI")
        self.assertIs(settings.environment, Environment.PRODUCTION)
        self.assertIs(settings.log_level, LogLevel.DEBUG)

    def test_env_isolation_between_tests(self) -> None:
        with patch.dict(os.environ, {"FEATUREGUARD_ENVIRONMENT": "testing"}, clear=True):
            overridden = Settings.from_env()
            self.assertIs(overridden.environment, Environment.TESTING)

        with patch.dict(os.environ, {}, clear=True):
            clean = Settings.from_env()
            self.assertIs(clean.environment, Environment.DEVELOPMENT)

    def test_explicit_mapping_does_not_read_os_environ(self) -> None:
        with patch.dict(os.environ, {"FEATUREGUARD_LOG_LEVEL": "ERROR"}, clear=True):
            settings = Settings.from_env(env={"FEATUREGUARD_ENVIRONMENT": "testing"})

        self.assertIs(settings.environment, Environment.TESTING)
        self.assertIs(settings.log_level, LogLevel.INFO)


class TestSettingsValidation(unittest.TestCase):
    """Tests for invalid environment and direct configuration values."""

    def test_invalid_env_environment_raises_value_error(self) -> None:
        with patch.dict(os.environ, {"FEATUREGUARD_ENVIRONMENT": "staging"}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                Settings.from_env()
        self.assertIn("Invalid environment", str(ctx.exception))

    def test_invalid_env_log_level_raises_value_error(self) -> None:
        with patch.dict(os.environ, {"FEATUREGUARD_LOG_LEVEL": "VERBOSE"}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                Settings.from_env()
        self.assertIn("Invalid log_level", str(ctx.exception))

    def test_empty_env_app_name_raises_value_error(self) -> None:
        with patch.dict(os.environ, {"FEATUREGUARD_APP_NAME": "   "}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                Settings.from_env()
        self.assertIn("app_name", str(ctx.exception))

    def test_invalid_direct_values_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            Settings(app_name="")
        with self.assertRaises(ValueError):
            Settings(environment="invalid")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            Settings(log_level="TRACE")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
