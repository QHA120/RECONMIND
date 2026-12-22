from __future__ import annotations

import json
import urllib.error
import urllib.request
from email.message import Message
from types import SimpleNamespace

import pytest
from reconmind import openrouter_provider
from reconmind.copilot.service import (
    MAX_COPILOT_RESPONSE_BYTES,
    DeterministicGroundedAdapter,
    _OpenRouterCopilotWrapper,
    _resolve_openrouter_chat_url,
    resolve_copilot_adapter,
)
from reconmind.enrichment import feeds


class _FakeHTTPResponse:
    def __init__(
        self,
        body: bytes,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._body = body
        self.status = status
        self.headers = headers or {}

    def read(self, amt: int = -1) -> bytes:
        return self._body if amt < 0 else self._body[:amt]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _FakeOpener:
    def __init__(self, response: _FakeHTTPResponse) -> None:
        self._response = response

    def open(self, req, timeout: float = 4.0):
        return self._response


def test_enrichment_disabled_by_default_and_never_calls_network(monkeypatch) -> None:
    monkeypatch.delenv("RECONMIND_ENRICHMENT_ENABLED", raising=False)

    def fail_opener(*args, **kwargs):
        raise AssertionError("network opener must not be called when disabled")

    monkeypatch.setattr(urllib.request, "build_opener", fail_opener)
    client = feeds.ThreatIntelFeedClient()
    assert client.enabled is False
    record = client.lookup_cve("CVE-2024-1234")
    assert record.feed_status == "offline"


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://api.first.org/data/v1/epss?cve=CVE-2024-1234",
        "https://evil.example/data/v1/epss",
        "https://www.cisa.gov@evil.example/feed.json",
        "https://api.first.org:8443/data/v1/epss",
    ],
)
def test_enrichment_rejects_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        feeds._http_get_json(bad_url)


def test_enrichment_blocks_redirects_and_oversized_responses(monkeypatch) -> None:
    req = urllib.request.Request(feeds.FIRST_EPSS_URL, method="GET")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        feeds._NoRedirectHandler().redirect_request(
            req,
            None,
            302,
            "Found",
            Message(),
            "https://evil.example/",
        )
    assert exc_info.value.code == 302

    oversized_body = b"{" + (b"a" * 100) + b"}"
    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *args, **kwargs: _FakeOpener(_FakeHTTPResponse(oversized_body)),
    )
    with pytest.raises(ValueError, match="maximum allowed size"):
        feeds._http_get_json(feeds.FIRST_EPSS_URL, max_bytes=32)

    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *args, **kwargs: _FakeOpener(
            _FakeHTTPResponse(b"{}", headers={"Content-Length": "9999"})
        ),
    )
    with pytest.raises(ValueError, match="maximum allowed size"):
        feeds._http_get_json(feeds.FIRST_EPSS_URL, max_bytes=32)


def test_enrichment_validates_cve_and_filters_reference_urls(monkeypatch) -> None:
    def fail_opener(*args, **kwargs):
        raise AssertionError("invalid CVE must be rejected before HTTP request")

    monkeypatch.setattr(urllib.request, "build_opener", fail_opener)
    client = feeds.ThreatIntelFeedClient(enabled=True)
    assert client.lookup_cve("CVE-2024-1234&extra=1").feed_status == "offline"
    assert client._fetch_epss("../etc/passwd") == (0.0, 0.0, False)

    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "descriptions": [{"lang": "en", "value": "Test CVE"}],
                    "references": [
                        {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234", "source": "nvd"},
                        {"url": "javascript:alert(1)", "source": "bad"},
                        {"url": "data:text/html,<script>alert(1)</script>", "source": "bad"},
                    ],
                }
            }
        ]
    }
    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *args, **kwargs: _FakeOpener(
            _FakeHTTPResponse(json.dumps(nvd_payload).encode("utf-8"))
        ),
    )
    _, _, _, _, refs, ok = client._fetch_nvd("CVE-2024-1234")
    assert ok is True
    assert refs == [
        {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234", "source": "nvd"}
    ]


def test_copilot_stays_offline_without_explicit_opt_in(monkeypatch) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test-key")
    monkeypatch.setenv("RECONMIND_COPILOT_PROVIDER", "openrouter")
    monkeypatch.delenv("RECONMIND_AI_EXTERNAL_ANALYSIS", raising=False)
    assert isinstance(resolve_copilot_adapter(), DeterministicGroundedAdapter)

    monkeypatch.setenv("RECONMIND_AI_EXTERNAL_ANALYSIS", "false")
    assert isinstance(resolve_copilot_adapter(), DeterministicGroundedAdapter)

    monkeypatch.setenv("RECONMIND_AI_EXTERNAL_ANALYSIS", "true")
    monkeypatch.delenv("RECONMIND_COPILOT_PROVIDER", raising=False)
    assert isinstance(resolve_copilot_adapter(), DeterministicGroundedAdapter)

    monkeypatch.setenv("RECONMIND_COPILOT_PROVIDER", "openrouter")
    assert isinstance(resolve_copilot_adapter(), _OpenRouterCopilotWrapper)


@pytest.mark.parametrize(
    "bad_base",
    [
        "http://openrouter.ai/api/v1",
        "https://evil.example/api/v1",
        "https://openrouter.ai@evil.example/api/v1",
        "https://openrouter.ai:8443/api/v1",
        "https://openrouter.ai/api/v2",
        "https://openrouter.ai/api/v1?x=1",
    ],
)
def test_copilot_rejects_invalid_openrouter_base_url(
    monkeypatch,
    capsys,
    bad_base: str,
) -> None:
    with pytest.raises(ValueError):
        _resolve_openrouter_chat_url(bad_base)

    monkeypatch.setenv("RECONMIND_AI_EXTERNAL_ANALYSIS", "true")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test-key")
    monkeypatch.setenv("OPENROUTER_BASE_URL", bad_base)

    import httpx

    def fail_client(*args, **kwargs):
        raise AssertionError("httpx.Client must not run for invalid base URL")

    monkeypatch.setattr(httpx, "Client", fail_client)
    output = _OpenRouterCopilotWrapper().generate(
        redacted_bundle="<UNTRUSTED_SCAN_EVIDENCE>\n</UNTRUSTED_SCAN_EVIDENCE>",
        question="Summarize findings",
    )
    assert "No active security findings" in output
    err = capsys.readouterr().err
    assert "ValueError" in err
    assert bad_base not in err


def test_copilot_disables_redirects_drops_referer_and_caps_response(
    monkeypatch,
    capsys,
) -> None:
    monkeypatch.setenv("RECONMIND_AI_EXTERNAL_ANALYSIS", "true")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test-secret")
    monkeypatch.delenv("OPENROUTER_BASE_URL", raising=False)

    captured: dict[str, object] = {}

    class _FakeStreamResp:
        def __init__(self, status_code: int, body_chunks: list[bytes], headers=None) -> None:
            self.status_code = status_code
            self._chunks = body_chunks
            self.headers = headers or {}

        def iter_bytes(self):
            return iter(self._chunks)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    scenario: dict[str, _FakeStreamResp] = {}

    class _FakeClient:
        def __init__(self, *, follow_redirects: bool, timeout: float) -> None:
            captured["follow_redirects"] = follow_redirects
            captured["timeout"] = timeout

        def stream(self, method: str, url: str, headers: dict, json: dict):
            captured["url"] = url
            captured["headers"] = headers
            return scenario["resp"]

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    import httpx

    monkeypatch.setattr(httpx, "Client", _FakeClient)

    scenario["resp"] = _FakeStreamResp(
        302,
        [b""],
        headers={"Location": "https://evil.example/steal"},
    )
    redirect_out = _OpenRouterCopilotWrapper().generate(
        redacted_bundle="<UNTRUSTED_SCAN_EVIDENCE>\n</UNTRUSTED_SCAN_EVIDENCE>",
        question="Check redirect",
    )
    assert "No active security findings" in redirect_out
    assert captured["follow_redirects"] is False
    assert captured["url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert "HTTP-Referer" not in captured["headers"]
    err = capsys.readouterr().err
    assert "RuntimeError" in err
    assert "sk-test-secret" not in err

    scenario["resp"] = _FakeStreamResp(
        200,
        [b"x" * (MAX_COPILOT_RESPONSE_BYTES + 1)],
    )
    oversized_out = _OpenRouterCopilotWrapper().generate(
        redacted_bundle="<UNTRUSTED_SCAN_EVIDENCE>\n</UNTRUSTED_SCAN_EVIDENCE>",
        question="Check size cap",
    )
    assert "No active security findings" in oversized_out
    assert "ValueError" in capsys.readouterr().err


def test_openrouter_provider_blocks_redirects(monkeypatch) -> None:
    req = urllib.request.Request(openrouter_provider.API_URL, method="POST")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        openrouter_provider._NoRedirectHandler().redirect_request(
            req,
            None,
            302,
            "Found",
            Message(),
            "https://evil.example/collect",
        )
    assert exc_info.value.code == 302

    seen_handlers: list[object] = []

    def fake_build_opener(*handlers):
        seen_handlers.extend(handlers)
        return SimpleNamespace(open=lambda r, timeout=45: _FakeHTTPResponse(b"ok"))

    monkeypatch.setattr(openrouter_provider, "build_opener", fake_build_opener)
    with openrouter_provider.urlopen(req, timeout=12) as resp:
        assert resp.read() == b"ok"
    assert any(isinstance(h, openrouter_provider._NoRedirectHandler) for h in seen_handlers)
    assert any(isinstance(h, urllib.request.HTTPSHandler) for h in seen_handlers)
