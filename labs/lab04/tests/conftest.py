"""Спільні фікстури та ізоляція середовища для тестів ЛР №4."""

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Видаляє NVD_API_KEY та блокує реальні мережеві запити через requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")
