"""Minimal FastAPI application initialization for FeatureGuard."""

from fastapi import FastAPI


app = FastAPI(
    title="FeatureGuard",
    version="0.1.0",
    description=(
        "FeatureGuard API for requirement traceability, adversarial testing, "
        "and stateful functional verification."
    ),
)


@app.get("/health")
def health_check() -> dict[str, str]:
    """Basic application liveness endpoint."""
    return {"status": "ok"}
