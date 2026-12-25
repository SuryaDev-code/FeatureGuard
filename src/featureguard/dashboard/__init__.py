"""SpecTrace local web dashboard foundation (ESC-1.3).

Presentation and usability layer over existing FeatureGuard services.
Never executes candidate code, never launches candidate apps, and never
overrides M4 deterministic verdicts.
"""

from featureguard.dashboard.app import create_dashboard_app

__all__ = ["create_dashboard_app"]
