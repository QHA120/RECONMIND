from __future__ import annotations

from collections.abc import Mapping
from typing import Any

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


def compute_priority_breakdown(
    *,
    in_kev: bool = False,
    epss: float | None = 0.0,
    cvss: float | None = None,
    severity: str = "info",
    criticality: int = 3,
    exposure: str = "unknown",
    weights: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    """Compute deterministic 0..100 composite score and explainable sub-score breakdown."""
    active_weights = dict(DEFAULT_SCORE_WEIGHTS)
    if weights:
        for key in DEFAULT_SCORE_WEIGHTS:
            if key in weights and isinstance(weights[key], (int, float)):
                active_weights[key] = float(weights[key])

    k_val = 1.0 if in_kev else 0.0
    e_val = max(0.0, min(1.0, float(epss or 0.0)))

    if cvss is not None:
        c_val = max(0.0, min(10.0, float(cvss)))
        cvss_source = "cvss"
    else:
        c_val = SEVERITY_CVSS_STANDIN.get(str(severity).strip().lower(), 0.0)
        cvss_source = "severity_standin"

    a_val = max(1.0, min(5.0, float(criticality or 3)))
    norm_exposure = str(exposure).strip().lower()
    if norm_exposure not in EXPOSURE_FACTOR:
        norm_exposure = "unknown"
    x_val = EXPOSURE_FACTOR[norm_exposure]

    kev_pts = round(100.0 * active_weights["kev"] * k_val, 2)
    epss_pts = round(100.0 * active_weights["epss"] * e_val, 2)
    cvss_pts = round(100.0 * active_weights["cvss"] * (c_val / 10.0), 2)
    crit_pts = round(100.0 * active_weights["criticality"] * (a_val / 5.0), 2)
    exp_pts = round(100.0 * active_weights["exposure"] * x_val, 2)

    raw_total = 100.0 * (
        active_weights["kev"] * k_val
        + active_weights["epss"] * e_val
        + active_weights["cvss"] * (c_val / 10.0)
        + active_weights["criticality"] * (a_val / 5.0)
        + active_weights["exposure"] * x_val
    )
    total = round(max(0.0, min(100.0, raw_total)), 2)

    return {
        "score": total,
        "kev": kev_pts,
        "epss": epss_pts,
        "cvss": cvss_pts,
        "criticality": crit_pts,
        "exposure": exp_pts,
        "inputs": {
            "in_kev": bool(in_kev),
            "epss": round(e_val, 5),
            "effective_cvss": round(c_val, 1),
            "cvss_source": cvss_source,
            "criticality": int(a_val),
            "exposure": norm_exposure,
        },
        "weights": active_weights,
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
    return float(
        compute_priority_breakdown(
            in_kev=in_kev,
            epss=epss,
            cvss=cvss,
            severity=severity,
            criticality=criticality,
            exposure=exposure,
            weights=weights,
        )["score"]
    )
