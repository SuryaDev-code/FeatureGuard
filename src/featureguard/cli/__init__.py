"""FeatureGuard CLI Foundation & Diagnostics package (M8.3)."""

from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.main import main
from featureguard.cli.parser import build_parser

__all__ = [
    "CLIError",
    "ExitCode",
    "build_parser",
    "main",
]
