from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from reconmind import cloud_runtime
from reconmind.api import create_app
from reconmind.cloud_runtime import CloudRuntimeStartupError


class FakeCloudRuntime:
    def __init__(self, events):
        self.events = events

    def close(self):
        self.events.append("closed")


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


def test_local_mode_remains_default(monkeypatch, tmp_path):
    monkeypatch.delenv("RECONMIND_MODE", raising=False)

    app = create_app(web_dir=tmp_path)

    assert app.state.mode == "local"
    routes = route_pairs(app)
    assert ("/api/scans", "GET") in routes
    assert ("/api/scans", "POST") in routes
    assert ("/api/auth/login", "POST") not in routes


def test_explicit_local_mode_keeps_local_routes(monkeypatch, tmp_path):
    monkeypatch.setenv("RECONMIND_MODE", "cloud")

    app = create_app(web_dir=tmp_path, mode="local")

    assert app.state.mode == "local"
    routes = route_pairs(app)
    assert ("/api/auth/login", "POST") not in routes
    assert ("/api/scans", "GET") in routes


def test_cloud_mode_registers_cloud_routes_without_local_fallback(tmp_path):
    app = create_app(web_dir=tmp_path, mode="cloud")

    assert app.state.mode == "cloud"
    routes = route_pairs(app)
    assert ("/api/auth/signup", "POST") in routes
    assert ("/api/auth/login", "POST") in routes
    assert ("/api/auth/session", "GET") in routes
    assert ("/api/auth/logout", "POST") in routes
    assert ("/api/scans", "GET") in routes
    assert ("/api/scans", "POST") in routes
    assert ("/api/scans/{scan_id}", "GET") in routes
    assert ("/api/scans/{scan_id}/ai-analyses", "GET") in routes
    assert ("/api/scans/{scan_id}/ai-analysis", "POST") in routes


def test_cloud_runtime_starts_and_closes_with_app_lifespan(
    monkeypatch,
    tmp_path,
):
    events = []
    runtime = FakeCloudRuntime(events)

    def factory():
        events.append("started")
        return runtime

    monkeypatch.setattr(
        cloud_runtime,
        "create_cloud_runtime",
        factory,
    )

    app = create_app(web_dir=tmp_path, mode="cloud")

    with TestClient(app, base_url="https://testserver") as client:
        assert events == ["started"]
        assert app.state.cloud_runtime is runtime

        response = client.get("/api/auth/session")
        assert response.status_code == 200
        assert response.json() == {
            "authenticated": False,
            "user": None,
        }

    assert events == ["started", "closed"]
    assert app.state.cloud_runtime is None


def test_cloud_startup_failure_prevents_application_start(
    monkeypatch,
    tmp_path,
):
    def fail_startup():
        raise CloudRuntimeStartupError("startup failed")

    monkeypatch.setattr(
        cloud_runtime,
        "create_cloud_runtime",
        fail_startup,
    )

    app = create_app(web_dir=tmp_path, mode="cloud")

    with pytest.raises(CloudRuntimeStartupError):
        with TestClient(app, base_url="https://testserver"):
            pass

    assert app.state.cloud_runtime is None


@pytest.mark.parametrize("invalid_mode", ["", "production", "sqlite", "invalid"])
def test_invalid_mode_is_rejected(invalid_mode, tmp_path):
    with pytest.raises(ValueError, match="RECONMIND_MODE"):
        create_app(web_dir=tmp_path, mode=invalid_mode)


def test_environment_selects_cloud_mode(monkeypatch, tmp_path):
    monkeypatch.setenv("RECONMIND_MODE", "cloud")

    app = create_app(web_dir=tmp_path)

    assert app.state.mode == "cloud"


def test_environment_mode_is_case_insensitive(monkeypatch, tmp_path):
    monkeypatch.setenv("RECONMIND_MODE", "CLOUD")

    app = create_app(web_dir=tmp_path)

    assert app.state.mode == "cloud"
