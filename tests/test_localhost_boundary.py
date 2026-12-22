from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from reconmind.api import create_app
from reconmind.core.rate_limit import SlidingWindowRateLimiter, client_ip_from_request
from reconmind.sqlite_data_client import LOCAL_ORG_ID


async def _raw_asgi_request(
    app,
    *,
    method: str,
    path: str,
    headers: list[tuple[bytes, bytes]],
    scheme: str = "http",
) -> tuple[int, dict[str, str], bytes]:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": scheme,
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8765),
    }
    sent_body = False
    status_code = 0
    resp_headers: dict[str, str] = {}
    body_parts: list[bytes] = []

    async def receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": b"{}", "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
            for key, val in message["headers"]:
                resp_headers[key.decode("latin-1").lower()] = val.decode("latin-1")
        elif message["type"] == "http.response.body":
            body_parts.append(message.get("body", b""))

    await app(scope, receive, send)
    return status_code, resp_headers, b"".join(body_parts)


def _make_app(tmp_path: Path):
    (tmp_path / "index.html").write_text("<!doctype html><title>RM</title>", "utf-8")
    return create_app(
        database_path=tmp_path / "boundary.sqlite3",
        web_dir=tmp_path,
        mode="local",
    )


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "127.0.0.1:8765",
        "localhost",
        "LOCALHOST:8765",
        "[::1]",
        "[::1]:8765",
    ],
)
def test_loopback_hosts_are_allowed(tmp_path: Path, host: str) -> None:
    app = _make_app(tmp_path)
    code, headers, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method="GET",
            path="/api/health",
            headers=[(b"host", host.encode("ascii"))],
        )
    )
    assert code == 200
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["cross-origin-opener-policy"] == "same-origin"
    assert "default-src 'none'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in headers


@pytest.mark.parametrize(
    "bad_host",
    [
        "evil.example",
        "evil.example:8765",
        "127.0.0.1.evil.example",
        "localhost.",
        "localhost:0",
        "localhost:080",
        "localhost:99999",
        "127.0.0.1@evil.example",
        "127.0.0.2",
        "0.0.0.0:8765",
        "testserver",
        "",
    ],
)
def test_non_loopback_or_malformed_hosts_are_rejected(
    tmp_path: Path,
    bad_host: str,
) -> None:
    app = _make_app(tmp_path)
    code, headers, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method="GET",
            path="/api/health",
            headers=[(b"host", bad_host.encode("ascii"))],
        )
    )
    assert code == 400
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cross-origin-resource-policy"] == "same-origin"


def test_missing_or_duplicate_host_header_rejected(tmp_path: Path) -> None:
    app = _make_app(tmp_path)
    missing_code, _, _ = asyncio.run(
        _raw_asgi_request(app, method="GET", path="/api/health", headers=[])
    )
    assert missing_code == 400

    dup_code, _, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method="GET",
            path="/api/health",
            headers=[(b"host", b"127.0.0.1:8765"), (b"host", b"evil.example")],
        )
    )
    assert dup_code == 400


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/v1/projects"),
        ("POST", "/api/v1/ai/chat"),
        ("POST", "/api/v1/scans/upload"),
        ("DELETE", f"/api/v1/orgs/{LOCAL_ORG_ID}/data"),
        ("POST", "/api/scans"),
    ],
)
@pytest.mark.parametrize(
    "bad_headers",
    [
        [(b"origin", b"https://evil.example")],
        [(b"origin", b"http://evil.example:8765")],
        [(b"origin", b"null")],
        [(b"origin", b"http://localhost:8765")],
        [(b"origin", b"https://127.0.0.1:8765")],
        [(b"origin", b"http://127.0.0.1:8765/path")],
        [(b"origin", b"http://127.0.0.1:8765"), (b"origin", b"https://evil.example")],
        [(b"sec-fetch-site", b"cross-site")],
        [(b"sec-fetch-site", b"same-site")],
        [(b"sec-fetch-site", b"same-origin"), (b"sec-fetch-site", b"cross-site")],
        [(b"referer", b"https://evil.example/attack")],
    ],
)
def test_cross_site_writes_blocked_on_legacy_and_v1(
    tmp_path: Path,
    method: str,
    path: str,
    bad_headers: list[tuple[bytes, bytes]],
) -> None:
    app = _make_app(tmp_path)
    code, headers, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method=method,
            path=path,
            headers=[(b"host", b"127.0.0.1:8765"), *bad_headers],
        )
    )
    assert code == 403
    assert headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in headers["content-security-policy"]


def test_same_origin_write_passes_boundary_check(tmp_path: Path) -> None:
    app = _make_app(tmp_path)
    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        resp = client.post(
            "/api/v1/projects",
            json={"name": "Boundary Smoke Project"},
            headers={
                "Origin": "http://127.0.0.1:8765",
                "Sec-Fetch-Site": "same-origin",
            },
        )
    assert resp.status_code == 201


def test_cross_site_api_reads_blocked_but_root_navigation_allowed(
    tmp_path: Path,
) -> None:
    app = _make_app(tmp_path)
    api_code, _, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method="GET",
            path="/api/v1/orgs",
            headers=[
                (b"host", b"127.0.0.1:8765"),
                (b"sec-fetch-site", b"cross-site"),
            ],
        )
    )
    assert api_code == 403

    nav_code, nav_headers, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method="GET",
            path="/",
            headers=[
                (b"host", b"127.0.0.1:8765"),
                (b"sec-fetch-site", b"cross-site"),
            ],
        )
    )
    assert nav_code == 200
    assert "frame-ancestors 'none'" in nav_headers["content-security-policy"]
    assert "connect-src 'self'" in nav_headers["content-security-policy"]


def test_rate_limiter_ignores_xff_and_caps_memory() -> None:
    fake_req = SimpleNamespace(
        headers={"x-forwarded-for": "203.0.113.9"},
        client=SimpleNamespace(host="127.0.0.1"),
    )
    assert client_ip_from_request(fake_req) == "127.0.0.1"

    limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60.0, max_keys=4)
    for i in range(50):
        limiter.check(f"ip:10.0.0.{i}")
    assert len(limiter._buckets) == 4
