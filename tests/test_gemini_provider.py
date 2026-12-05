import json
from types import SimpleNamespace

import pytest
from reconmind.ai import AIAnalysisRequest, AIAnalysisResponse
from reconmind.gemini_provider import (
    GeminiProvider,
    GeminiProviderError,
    build_anonymized_context,
)
from reconmind.surface_analysis import ServiceEvidence, SurfaceFinding


def sample_request():

    evidence = ServiceEvidence(
        host="192.168.56.102",
        port=22,
        protocol="tcp",
        service="ssh",
        product="OpenSSH",
        version="8.0",
    )

    finding = SurfaceFinding(
        id="test-finding",
        rule_id="remote-admin-service-observed",
        priority="info",
        title="Remote administration service observed",
        observation="SSH was observed. Review access restrictions.",
        evidence=(evidence,),
    )

    return AIAnalysisRequest(
        analysis_sha256="a" * 64,
        findings=(finding,),
    )


class FakeModels:

    def __init__(self, response_text=None, error=None):
        self.response_text = response_text
        self.error = error
        self.contents = None
        self.config = None

    def generate_content(self, **kwargs):
        self.contents = kwargs["contents"]
        self.config = kwargs["config"]

        if self.error:
            raise self.error

        return SimpleNamespace(text=self.response_text)


class FakeClient:

    def __init__(self, models):
        self.models = models


def test_context_anonymizes_host_identifier():

    context = build_anonymized_context(sample_request())
    serialized = json.dumps(context)

    assert "192.168.56.102" not in serialized
    assert "asset-001" in serialized
    assert "OpenSSH" in serialized


def test_gemini_outbound_payload_redacts_private_terms_and_secrets(monkeypatch):
    monkeypatch.setenv(
        "RECONMIND_AI_REDACT_TERMS",
        "Acme Corp;classified-zone",
    )
    finding = SurfaceFinding(
        id="private-finding",
        rule_id="remote-admin-service-observed",
        priority="high",
        title="Acme Corp gateway in classified-zone",
        observation="Password=GeminiPrivate123",
        evidence=(
            ServiceEvidence(
                host="192.0.2.45",
                port=22,
                protocol="tcp",
                service="ssh",
                product="OpenSSH",
                version="8.0",
            ),
        ),
    )
    request = AIAnalysisRequest(
        analysis_sha256="c" * 64,
        findings=(finding,),
    )
    output = {
        "summary": "An SSH service was observed.",
        "observations": ["SSH was observed."],
        "recommendations": ["Review SSH access controls."],
        "limitations": ["No exploitation was performed."],
    }
    models = FakeModels(json.dumps(output))
    provider = GeminiProvider(
        api_key="fake-test-key",
        model="test-model",
        client=FakeClient(models),
    )

    provider.analyze(request)
    outbound_text = models.contents

    assert "Acme Corp" not in outbound_text
    assert "classified-zone" not in outbound_text
    assert "GeminiPrivate123" not in outbound_text
    assert "[redacted-private-term]" in outbound_text
    assert "[redacted-secret]" in outbound_text
    assert '"service": "ssh"' in outbound_text
    assert '"product": "OpenSSH"' in outbound_text
    assert '"version": "8.0"' in outbound_text
    assert '"port": 22' in outbound_text


def test_gemini_provider_returns_structured_response():

    output = {
        "summary": "An SSH service was observed.",
        "observations": [
            "Remote administration was observed."
        ],
        "recommendations": [
            "Review SSH access restrictions."
        ],
        "limitations": [
            "The scan does not confirm a vulnerability."
        ],
    }

    models = FakeModels(json.dumps(output))

    provider = GeminiProvider(
        api_key="fake-test-key",
        model="test-model",
        client=FakeClient(models),
    )

    response = provider.analyze(sample_request())

    assert isinstance(response, AIAnalysisResponse)
    assert response.provider == "google-gemini"
    assert response.recommendations == (
        "Review SSH access restrictions.",
    )
    assert "192.168.56.102" not in models.contents
    assert models.config.response_mime_type == "application/json"


def test_gemini_provider_rejects_invalid_json():

    provider = GeminiProvider(
        api_key="fake-test-key",
        model="test-model",
        client=FakeClient(FakeModels("not valid json")),
    )

    with pytest.raises(GeminiProviderError):
        provider.analyze(sample_request())


def test_gemini_provider_rejects_empty_response():

    provider = GeminiProvider(
        api_key="fake-test-key",
        model="test-model",
        client=FakeClient(FakeModels("")),
    )

    with pytest.raises(GeminiProviderError):
        provider.analyze(sample_request())


def test_gemini_provider_maps_rate_limit():

    class RateLimitError(Exception):
        code = 429

    provider = GeminiProvider(
        api_key="fake-test-key",
        model="test-model",
        client=FakeClient(
            FakeModels(error=RateLimitError("simulated"))
        ),
    )

    with pytest.raises(GeminiProviderError) as error:
        provider.analyze(sample_request())

    assert error.value.status_code == 429


def test_gemini_provider_requires_api_key():

    with pytest.raises(GeminiProviderError):
        GeminiProvider(api_key="")
