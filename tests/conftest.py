from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_ai_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent a developer's local .env AI keys from triggering live API calls in pytest."""
    for key in (
        "OPENROUTER_API_KEY",
        "GEMINI_API_KEY",
        "RECONMIND_AI_PROVIDER",
        "RECONMIND_COPILOT_PROVIDER",
        "RECONMIND_AI_EXTERNAL_ANALYSIS",
        "RECONMIND_OPENROUTER_MODEL",
        "OPENROUTER_MODEL",
        "RECONMIND_AI_MODEL",
        "RECONMIND_GEMINI_MODEL",
    ):
        monkeypatch.delenv(key, raising=False)
