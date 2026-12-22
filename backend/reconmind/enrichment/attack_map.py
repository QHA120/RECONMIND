from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AttackTechniqueMatch:
    technique_id: str
    technique_name: str
    tactic: str
    rationale: str

    def to_dict(self) -> dict[str, str]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "rationale": self.rationale,
        }


_CATEGORY_TECHNIQUES: dict[str, tuple[AttackTechniqueMatch, ...]] = {
    "exposed_admin_service": (
        AttackTechniqueMatch(
            technique_id="T1133",
            technique_name="External Remote Services",
            tactic="Initial Access",
            rationale="Remote management interface is reachable and may allow external login.",
        ),
        AttackTechniqueMatch(
            technique_id="T1078",
            technique_name="Valid Accounts",
            tactic="Initial Access",
            rationale="Exposed administration services are primary targets for credential abuse.",
        ),
    ),
    "exposed_database": (
        AttackTechniqueMatch(
            technique_id="T1190",
            technique_name="Exploit Public-Facing Application",
            tactic="Initial Access",
            rationale="Directly reachable database port increases exploit exposure.",
        ),
        AttackTechniqueMatch(
            technique_id="T1213",
            technique_name="Data from Information Repositories",
            tactic="Collection",
            rationale="Exposed database services expose structured application records.",
        ),
    ),
    "outdated_software": (
        AttackTechniqueMatch(
            technique_id="T1190",
            technique_name="Exploit Public-Facing Application",
            tactic="Initial Access",
            rationale="Unpatched or end-of-life software versions carry known exploit paths.",
        ),
    ),
    "weak_tls": (
        AttackTechniqueMatch(
            technique_id="T1040",
            technique_name="Network Sniffing",
            tactic="Credential Access",
            rationale="Deprecated TLS protocols or weak ciphers risk passive traffic capture.",
        ),
        AttackTechniqueMatch(
            technique_id="T1557",
            technique_name="Adversary-in-the-Middle",
            tactic="Credential Access",
            rationale="Weak transport negotiation enables downgrade or interception attacks.",
        ),
    ),
    "default_credentials": (
        AttackTechniqueMatch(
            technique_id="T1078.001",
            technique_name="Valid Accounts: Default Accounts",
            tactic="Initial Access",
            rationale="Factory or unauthenticated default credentials grant immediate access.",
        ),
    ),
    "unnecessary_service": (
        AttackTechniqueMatch(
            technique_id="T1046",
            technique_name="Network Service Discovery",
            tactic="Discovery",
            rationale="Legacy or unnecessary network daemons expand the reachable attack surface.",
        ),
        AttackTechniqueMatch(
            technique_id="T1133",
            technique_name="External Remote Services",
            tactic="Initial Access",
            rationale="Unneeded file or RPC services provide unintended lateral entry points.",
        ),
    ),
    "missing_encryption": (
        AttackTechniqueMatch(
            technique_id="T1040",
            technique_name="Network Sniffing",
            tactic="Credential Access",
            rationale="Cleartext transport exposes credentials and session tokens in transit.",
        ),
    ),
    "injection": (
        AttackTechniqueMatch(
            technique_id="T1190",
            technique_name="Exploit Public-Facing Application",
            tactic="Initial Access",
            rationale="Input injection flaw allows unauthorized query or code execution.",
        ),
        AttackTechniqueMatch(
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            tactic="Execution",
            rationale="Server-side injection can escalate to arbitrary interpreter execution.",
        ),
    ),
    "misconfiguration": (
        AttackTechniqueMatch(
            technique_id="T1190",
            technique_name="Exploit Public-Facing Application",
            tactic="Initial Access",
            rationale="Insecure service or header configuration weakens boundary controls.",
        ),
    ),
    "info_disclosure": (
        AttackTechniqueMatch(
            technique_id="T1592",
            technique_name="Gather Victim Host Information",
            tactic="Reconnaissance",
            rationale="Exposed banners, debug endpoints, or metadata reveal internal versions.",
        ),
    ),
    "other": (
        AttackTechniqueMatch(
            technique_id="T1595",
            technique_name="Active Scanning",
            tactic="Reconnaissance",
            rationale="Observed service fingerprint provides reconnaissance signal to attackers.",
        ),
    ),
}

_CWE_OVERRIDES: dict[str, AttackTechniqueMatch] = {
    "CWE-78": AttackTechniqueMatch(
        technique_id="T1059",
        technique_name="Command and Scripting Interpreter",
        tactic="Execution",
        rationale="CWE-78 OS command injection maps directly to interpreter execution.",
    ),
    "CWE-89": AttackTechniqueMatch(
        technique_id="T1190",
        technique_name="Exploit Public-Facing Application",
        tactic="Initial Access",
        rationale="CWE-89 SQL injection enables exploitation of application data tiers.",
    ),
    "CWE-287": AttackTechniqueMatch(
        technique_id="T1078",
        technique_name="Valid Accounts",
        tactic="Initial Access",
        rationale="CWE-287 improper authentication facilitates unauthorized account access.",
    ),
    "CWE-798": AttackTechniqueMatch(
        technique_id="T1078.001",
        technique_name="Valid Accounts: Default Accounts",
        tactic="Initial Access",
        rationale="CWE-798 hard-coded credentials expose predictable account access.",
    ),
}


def map_finding_to_attack(
    *,
    category: str = "other",
    service: str = "",
    port: int | None = None,
    cwe_ids: list[str] | None = None,
    title: str = "",
) -> list[AttackTechniqueMatch]:
    """Deterministically map finding attributes to MITRE ATT&CK Enterprise techniques."""
    matches: list[AttackTechniqueMatch] = []
    seen_ids: set[str] = set()

    for cwe in cwe_ids or []:
        norm_cwe = str(cwe).strip().upper()
        if norm_cwe in _CWE_OVERRIDES:
            tech = _CWE_OVERRIDES[norm_cwe]
            if tech.technique_id not in seen_ids:
                seen_ids.add(tech.technique_id)
                matches.append(tech)

    norm_cat = str(category or "other").strip().lower()
    for tech in _CATEGORY_TECHNIQUES.get(norm_cat, _CATEGORY_TECHNIQUES["other"]):
        if tech.technique_id not in seen_ids:
            seen_ids.add(tech.technique_id)
            matches.append(tech)

    svc_lower = f"{service} {title}".lower()
    if (port in {22, 3389, 5985, 5986} or any(s in svc_lower for s in ("ssh", "rdp", "winrm"))):
        lateral = AttackTechniqueMatch(
            technique_id="T1021",
            technique_name="Remote Services",
            tactic="Lateral Movement",
            rationale="Administrative protocol on host supports authenticated lateral movement.",
        )
        if lateral.technique_id not in seen_ids:
            seen_ids.add(lateral.technique_id)
            matches.append(lateral)

    return matches


def describe_technique_ids(
    technique_ids: list[str],
    *,
    category: str = "other",
    service: str = "",
    port: int | None = None,
    cwe_ids: list[str] | None = None,
    title: str = "",
) -> list[dict[str, Any]]:
    """Return structured MITRE ATT&CK objects for stored technique IDs."""
    computed = {
        m.technique_id: m.to_dict()
        for m in map_finding_to_attack(
            category=category,
            service=service,
            port=port,
            cwe_ids=cwe_ids,
            title=title,
        )
    }
    catalog: dict[str, dict[str, str]] = dict(computed)
    for tech_list in _CATEGORY_TECHNIQUES.values():
        for m in tech_list:
            catalog.setdefault(m.technique_id, m.to_dict())
    for m in _CWE_OVERRIDES.values():
        catalog.setdefault(m.technique_id, m.to_dict())

    result: list[dict[str, Any]] = []
    for tid in technique_ids:
        norm = str(tid).strip().upper()
        if norm in catalog:
            result.append(catalog[norm])
        elif norm:
            result.append(
                {
                    "technique_id": norm,
                    "technique_name": norm,
                    "tactic": "Discovery",
                    "rationale": "Mapped from vulnerability telemetry.",
                }
            )
    return result
