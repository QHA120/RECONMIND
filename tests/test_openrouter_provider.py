import json
from pathlib import Path
from urllib.error import HTTPError

import pytest
from reconmind.ai import AIAnalysisRequest, build_ai_analysis_request
from reconmind.nmap_import import parse_nmap_xml
from reconmind.openrouter_provider import (
    OpenRouterProvider,
    OpenRouterProviderError,
    build_anonymized_context,
)
from reconmind.surface_analysis import (
    ServiceEvidence,
    SurfaceFinding,
    analyze_surface_payload,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


def _request():
    payload = parse_nmap_xml(FIXTURE).payload
    analysis = analyze_surface_payload(payload)
    return build_ai_analysis_request(analysis)


def _valid_output():
    return {
        "summary": "Two services were observed during the scan.",
        "observations": ["SSH was observed on TCP port 22."],
        "recommendations": ["Review SSH configuration and access controls."],
        "limitations": ["No exploitation or authentication testing was performed."],
    }


class FakeResponse:
    def __init__(self, payload):
        self.raw = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit=-1):
        return self.raw[:limit]


def test_requires_api_key():
    with pytest.raises(OpenRouterProviderError):
        OpenRouterProvider("")


def test_from_environment_requires_api_key(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    with pytest.raises(OpenRouterProviderError) as exc:
        OpenRouterProvider.from_environment()

    assert exc.value.status_code == 503


def test_anonymized_context_does_not_include_original_hosts():
    request = _request()
    context = json.dumps(build_anonymized_context(request))

    original_hosts = {
        evidence.host
        for finding in request.findings
        for evidence in finding.evidence
    }

    assert "asset-001" in context
    assert all(host not in context for host in original_hosts)


def test_anonymized_context_redacts_identifiers_from_all_text_fields():
    finding = SurfaceFinding(
        id="private-finding-id",
        rule_id="remote-admin-203.0.113.7",
        priority="high",
        title="SSH on scanner.local via https://portal.example.test/admin",
        observation=(
            "Check node.internal and 198.51.100.23; IPv6 2001:db8::5; "
            "MAC 00:11:22:33:44:55; contact admin@example.test."
        ),
        evidence=(
            ServiceEvidence(
                host="scanner.local",
                port=443,
                protocol="tcp 192.0.2.99",
                service="ssh",
                product="OpenSSH server.internal",
                version="8.0",
            ),
        ),
    )
    request = AIAnalysisRequest(
        analysis_sha256="a" * 64,
        findings=(finding,),
    )

    context = json.dumps(build_anonymized_context(request))

    identifiers = (
        "scanner.local",
        "portal.example.test",
        "node.internal",
        "server.internal",
        "203.0.113.7",
        "198.51.100.23",
        "192.0.2.99",
        "2001:db8::5",
        "00:11:22:33:44:55",
        "admin@example.test",
    )
    assert all(identifier not in context for identifier in identifiers)

    assert "asset-001" in context
    assert "[redacted-url]" in context
    assert "[redacted-host]" in context
    assert "[redacted-ip]" in context
    assert "[redacted-mac]" in context
    assert "[redacted-email]" in context

    # Useful service evidence remains available to the AI provider.
    assert '"port": 443' in context
    assert '"protocol": "tcp [redacted-ip]"' in context
    assert '"service": "ssh"' in context
    assert '"product": "OpenSSH [redacted-host]"' in context
    assert '"version": "8.0"' in context


def test_openrouter_outbound_payload_redacts_private_terms_and_secrets(monkeypatch):
    monkeypatch.setenv(
        "RECONMIND_AI_REDACT_TERMS",
        "Acme Corp;classified-zone",
    )
    github_token = "ghp_" + ("A" * 36)
    openrouter_token = "sk-or-v1-" + ("B" * 32)
    jwt = (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJzdWIiOiIxMjMifQ."
        "signature123456789"
    )

    finding = SurfaceFinding(
        id="private-finding",
        rule_id="remote-admin-service-observed",
        priority="high",
        title="Acme Corp gateway in classified-zone",
        observation=(
            "Password=TopSecretPass123; "
            f"api_key={openrouter_token}; "
            f"Bearer {jwt}; "
            f"github token {github_token}"
        ),
        evidence=(
            ServiceEvidence(
                host="192.0.2.44",
                port=443,
                protocol="tcp",
                service="https",
                product="OpenSSH",
                version="8.0",
            ),
        ),
    )
    request_data = AIAnalysisRequest(
        analysis_sha256="b" * 64,
        findings=(finding,),
    )

    captured = {}
    api_response = {
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"content": json.dumps(_valid_output())},
            }
        ]
    }

    def fake_urlopen(request, timeout):
        captured["body"] = json.loads(request.data)
        return FakeResponse(api_response)

    monkeypatch.setattr("reconmind.openrouter_provider.urlopen", fake_urlopen)
    OpenRouterProvider("test-key").analyze(request_data)

    outbound_text = captured["body"]["messages"][1]["content"]

    for private_value in (
        "Acme Corp",
        "classified-zone",
        "TopSecretPass123",
        openrouter_token,
        jwt,
        github_token,
    ):
        assert private_value not in outbound_text

    assert "[redacted-private-term]" in outbound_text
    assert "[redacted-secret]" in outbound_text
    assert "[redacted-token]" in outbound_text
    assert '"service": "https"' in outbound_text
    assert '"product": "OpenSSH"' in outbound_text
    assert '"version": "8.0"' in outbound_text
    assert '"port": 443' in outbound_text


def test_successful_analysis_uses_structured_openrouter_request(monkeypatch):
    captured = {}

    api_response = {
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"content": json.dumps(_valid_output())},
            }
        ]
    }

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["headers"] = request.headers
        captured["body"] = json.loads(request.data)
        captured["timeout"] = timeout
        return FakeResponse(api_response)

    monkeypatch.setattr("reconmind.openrouter_provider.urlopen", fake_urlopen)

    provider = OpenRouterProvider("test-key")
    result = provider.analyze(_request())

    assert result.provider == "openrouter"
    assert result.summary == _valid_output()["summary"]
    assert result.observations == tuple(_valid_output()["observations"])
    assert captured["url"].endswith("/chat/completions")
    assert captured["body"]["model"] == "openrouter/free"
    assert captured["body"]["response_format"]["type"] == "json_schema"
    assert captured["timeout"] == 45


def test_rejects_invalid_structured_response(monkeypatch):
    api_response = {
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"content": '{"summary": ""}'},
            }
        ]
    }

    monkeypatch.setattr(
        "reconmind.openrouter_provider.urlopen",
        lambda *args, **kwargs: FakeResponse(api_response),
    )

    provider = OpenRouterProvider("test-key")

    with pytest.raises(OpenRouterProviderError):
        provider.analyze(_request())


def test_maps_rate_limit_response(monkeypatch):
    def fake_urlopen(*args, **kwargs):
        raise HTTPError(
            url="https://openrouter.ai/api/v1/chat/completions",
            code=429,
            msg="Rate limit",
            hdrs=None,
            fp=None,
        )

    monkeypatch.setattr("reconmind.openrouter_provider.urlopen", fake_urlopen)

    provider = OpenRouterProvider("test-key")

    with pytest.raises(OpenRouterProviderError) as exc:
        provider.analyze(_request())

    assert exc.value.status_code == 429


def test_maps_timeout(monkeypatch):
    def fake_urlopen(*args, **kwargs):
        raise TimeoutError("simulated timeout")

    monkeypatch.setattr("reconmind.openrouter_provider.urlopen", fake_urlopen)

    provider = OpenRouterProvider("test-key")

    with pytest.raises(OpenRouterProviderError) as exc:
        provider.analyze(_request())

    assert exc.value.status_code == 504
