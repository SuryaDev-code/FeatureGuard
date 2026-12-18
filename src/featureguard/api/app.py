"""Minimal FastAPI application initialization for FeatureGuard."""

from fastapi import FastAPI

from featureguard import __version__


app = FastAPI(
    title="FeatureGuard",
    version=__version__,
    description=(
        "FeatureGuard API for requirement traceability, adversarial testing, "
        "and stateful functional verification."
    ),
)


@app.get("/health")
def health_check() -> dict[str, str]:
    """Basic application liveness endpoint."""
    return {"status": "ok"}
