from __future__ import annotations

from collections.abc import Mapping

DEFAULT_SCORE_WEIGHTS: dict[str, float] = {
    "kev": 0.30,
    "epss": 0.25,
    "cvss": 0.20,
    "criticality": 0.15,
    "exposure": 0.10,
}

SEVERITY_CVSS_STANDIN: dict[str, float] = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.0,
}

EXPOSURE_FACTOR: dict[str, float] = {
    "internet": 1.0,
    "unknown": 0.5,
    "internal": 0.2,
}


def compute_priority_score(
    *,
    in_kev: bool = False,
    epss: float | None = 0.0,
    cvss: float | None = None,
    severity: str = "info",
    criticality: int = 3,
    exposure: str = "unknown",
    weights: Mapping[str, float] | None = None,
) -> float:
    """Compute deterministic 0..100 priority score per spec formula."""
    active_weights = dict(DEFAULT_SCORE_WEIGHTS)
    if weights:
        for key in DEFAULT_SCORE_WEIGHTS:
            if key in weights and isinstance(weights[key], (int, float)):
                active_weights[key] = float(weights[key])

    k_val = 1.0 if in_kev else 0.0
    e_val = max(0.0, min(1.0, float(epss or 0.0)))

    if cvss is not None:
        c_val = max(0.0, min(10.0, float(cvss)))
    else:
        c_val = SEVERITY_CVSS_STANDIN.get(str(severity).strip().lower(), 0.0)

    a_val = max(1.0, min(5.0, float(criticality or 3)))
    x_val = EXPOSURE_FACTOR.get(str(exposure).strip().lower(), 0.5)

    raw_score = 100.0 * (
        active_weights["kev"] * k_val
        + active_weights["epss"] * e_val
        + active_weights["cvss"] * (c_val / 10.0)
        + active_weights["criticality"] * (a_val / 5.0)
        + active_weights["exposure"] * x_val
    )
    clamped = max(0.0, min(100.0, raw_score))
    return round(clamped, 2)
