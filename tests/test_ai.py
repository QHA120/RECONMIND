from pathlib import Path

import pytest
from reconmind.ai import (
    AIAnalysisRequest,
    AIAnalysisResponse,
    build_ai_analysis_request,
    run_analysis_provider,
)
from reconmind.nmap_import import parse_nmap_xml, write_import_json
from reconmind.surface_analysis import analyze_surface

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


class FakeProvider:
    name = "test-provider"

    def __init__(self) -> None:
        self.requests: list[AIAnalysisRequest] = []

    def analyze(self, request: AIAnalysisRequest) -> AIAnalysisResponse:
        self.requests.append(request)
        return AIAnalysisResponse(
            provider=self.name,
            summary="Review the imported service observations.",
            observations=("A service label requires human review.",),
            limitations=("The result is based on imported data only.",),
        )


def test_ai_interface_builds_request_without_calling_provider(tmp_path: Path) -> None:
    imported_path = tmp_path / "scan.json"
    write_import_json(parse_nmap_xml(FIXTURE).payload, imported_path)
    analysis = analyze_surface(imported_path)
    provider = FakeProvider()

    request = build_ai_analysis_request(analysis)
    assert provider.requests == []
    assert request.findings == tuple(analysis.findings)
    assert len(request.analysis_sha256) == 64

    response = run_analysis_provider(provider, request)
    assert provider.requests == [request]
    assert response.provider == provider.name


def test_ai_interface_rejects_mismatched_provider_response() -> None:
    class MismatchedProvider(FakeProvider):
        def analyze(self, request: AIAnalysisRequest) -> AIAnalysisResponse:
            return AIAnalysisResponse(
                provider="another-provider",
                summary="A summary.",
                observations=(),
                limitations=(),
            )

    with pytest.raises(ValueError, match="does not match"):
        run_analysis_provider(MismatchedProvider(), AIAnalysisRequest("0" * 64, ()))
