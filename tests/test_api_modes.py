from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from reconmind.api import create_app


def route_pairs(app):
    """Collect routes from both direct and deferred FastAPI routers."""
    result = set()

    def collect(routes):
        for route in routes:
            original_router = getattr(route, "original_router", None)
            nested_routes = getattr(original_router, "routes", None)

            if nested_routes is not None:
                collect(nested_routes)
                continue

            route_path = getattr(route, "path", None)
            for method in getattr(route, "methods", set()):
                if route_path is not None:
                    result.add((route_path, method))

    collect(app.routes)
    return result


def test_local_mode_is_default_and_registers_v1_without_cloud_routes(
    monkeypatch,
    tmp_path,
):
    monkeypatch.delenv("RECONMIND_MODE", raising=False)

    app = create_app(
        database_path=tmp_path / "reconmind.sqlite3",
        web_dir=tmp_path,
    )

    assert app.state.mode == "local"
    assert app.state.local_runtime is not None

    routes = route_pairs(app)
    assert ("/api/scans", "GET") in routes
    assert ("/api/scans", "POST") in routes
    assert not any(path.endswith("/auth/login") for path, _ in routes)
    assert not any(path.endswith("/billing/subscription") for path, _ in routes)

    with TestClient(app, base_url="http://127.0.0.1") as client:
        assert client.get("/api/v1/orgs").status_code == 200
        assert client.get("/api/v1/projects").status_code == 200
        assert client.post("/api/v1/scans/upload").status_code == 422
        assert client.get("/api/v1/billing/subscription").status_code == 404


def test_environment_local_mode_is_case_insensitive(monkeypatch, tmp_path):
    monkeypatch.setenv("RECONMIND_MODE", "LOCAL")

    app = create_app(
        database_path=tmp_path / "reconmind.sqlite3",
        web_dir=tmp_path,
    )

    assert app.state.mode == "local"


@pytest.mark.parametrize(
    "invalid_mode",
    ["cloud", "CLOUD", "", "production", "sqlite", "invalid"],
)
def test_cloud_and_invalid_modes_are_rejected(invalid_mode, tmp_path):
    with pytest.raises(ValueError, match="RECONMIND_MODE"):
        create_app(
            database_path=tmp_path / "reconmind.sqlite3",
            web_dir=tmp_path,
            mode=invalid_mode,
        )
