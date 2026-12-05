from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Protocol

from reconmind.surface_analysis import SurfaceAnalysis, SurfaceFinding, format_analysis_json


@dataclass(frozen=True)
class AIAnalysisRequest:
    analysis_sha256: str
    findings: tuple[SurfaceFinding, ...]


@dataclass(frozen=True)
class AIAnalysisResponse:
    provider: str
    summary: str
    observations: tuple[str, ...]
    limitations: tuple[str, ...]
    recommendations: tuple[str, ...] = ()


class AnalysisProvider(Protocol):
    """Provider boundary; implementations are injected explicitly by the caller."""

    @property
    def name(self) -> str: ...

    def analyze(self, request: AIAnalysisRequest) -> AIAnalysisResponse: ...


def build_ai_analysis_request(analysis: SurfaceAnalysis) -> AIAnalysisRequest:
    """Build a reproducibly identified request without making a provider call."""
    report_bytes = (format_analysis_json(analysis) + "\n").encode()
    return AIAnalysisRequest(
        analysis_sha256=hashlib.sha256(report_bytes).hexdigest(),
        findings=tuple(analysis.findings),
    )


def run_analysis_provider(
    provider: AnalysisProvider, request: AIAnalysisRequest
) -> AIAnalysisResponse:
    """Invoke an explicitly supplied provider and reject malformed responses."""
    response = provider.analyze(request)
    if not isinstance(response, AIAnalysisResponse):
        raise TypeError("Analysis providers must return an AIAnalysisResponse")
    if (
        not isinstance(response.provider, str)
        or not response.provider.strip()
        or not isinstance(response.summary, str)
        or not response.summary.strip()
    ):
        raise ValueError("Analysis provider responses require a provider name and summary")
    if response.provider != provider.name:
        raise ValueError("Analysis response provider name does not match the provider")
    if (
        not isinstance(response.observations, tuple)
        or not all(isinstance(item, str) for item in response.observations)
        or not isinstance(response.limitations, tuple)
        or not all(isinstance(item, str) for item in response.limitations)
        or not isinstance(response.recommendations, tuple)
        or not all(isinstance(item, str) for item in response.recommendations)
    ):
        raise ValueError("Analysis provider observations and limitations must be text tuples")
    return response
