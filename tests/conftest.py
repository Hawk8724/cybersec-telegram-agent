"""Global pytest fixtures ensuring tests never hit live external APIs."""

from __future__ import annotations

import pytest

from app.config import settings


@pytest.fixture(autouse=True)
def _force_mock_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LLM_PROVIDER", "mock")
