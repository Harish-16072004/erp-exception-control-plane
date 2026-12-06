"""ASGI compatibility entrypoint matching `apps.orchestrator_api.main:app`."""

from orchestrator_api.main import app

__all__ = ["app"]
