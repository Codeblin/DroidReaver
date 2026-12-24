from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_real_browser(monkeypatch) -> None:
    """A run in a terminal opens the web dashboard; tests must never open the developer's browser."""
    monkeypatch.setattr("webbrowser.open", lambda *_a, **_k: False)
