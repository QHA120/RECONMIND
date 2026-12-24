from __future__ import annotations

from typing import Any

from reconmind.importers.normalize import (
    NormalizedAssetRef,
    NormalizedFinding,
    NormalizedHostRecord,
    ParsedScanArtifact,
    ScanCoverage,
    classify_category,
    extract_cves,
    extract_cwes,
    normalize_severity,
    parse_cvss,
    parse_scan_timestamp,
    truncate_evidence,
)


def import_trivy_json(data: dict[str, Any]) -> ParsedScanArtifact:
    artifact_name = str(data.get("ArtifactName") or "trivy-target").strip()
    metadata = data.get("Metadata") if isinstance(data.get("Metadata"), dict) else {}
    os_info = metadata.get("OS") if isinstance(metadata.get("OS"), dict) else {}
    os_name = None
    if os_info.get("Family"):
        os_name = f"{os_info.get('Family')} {os_info.get('Name', '')}".strip()

    asset = NormalizedAssetRef(hostname=artifact_name, os=os_name)
    findings: list[NormalizedFinding] = []
    scanned_targets: list[str] = []

    results = data.get("Results") if isinstance(data.get("Results"), list) else []
    for res in results:
        if not isinstance(res, dict):
            continue
        target_name = str(res.get("Target") or artifact_name).strip()
        if target_name:
            scanned_targets.append(target_name.lower())
        vulns = res.get("Vulnerabilities") if isinstance(res.get("Vulnerabilities"), list) else []
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "").strip()
            pkg_name = str(vuln.get("PkgName") or "").strip()
            installed = str(vuln.get("InstalledVersion") or "").strip()
            fixed = str(vuln.get("FixedVersion") or "").strip()
            raw_title = str(vuln.get("Title") or "").strip()
            title = (
                f"{vuln_id}: {raw_title}"
                if vuln_id and raw_title
                else (raw_title or f"{vuln_id} in {pkg_name}".strip())
            )

            cves = extract_cves(vuln_id, title)
            raw_cwes = vuln.get("CweIDs")
            cwe_candidates: list[str] = (
                [str(c) for c in raw_cwes] if isinstance(raw_cwes, list) else []
            )
            location = f"{target_name}|{pkg_name}".lower() if pkg_name else target_name.lower()
            cvss_val: float | None = None
            cvss_map = vuln.get("CVSS")
            if isinstance(cvss_map, dict):
                for vendor_scores in cvss_map.values():
                    if isinstance(vendor_scores, dict) and "V3Score" in vendor_scores:
                        cvss_val = parse_cvss(vendor_scores.get("V3Score"))
                        if cvss_val is not None:
                            break

            severity = normalize_severity(str(vuln.get("Severity") or ""), cvss=cvss_val)
            desc = str(vuln.get("Description") or "").strip()
            cwes = extract_cwes(*cwe_candidates, desc)
            evidence = "\n".join(
                part
                for part in (
                    f"Target: {target_name}",
                    f"Package: {pkg_name} {installed}".strip() if pkg_name else "",
                    f"Fixed in: {fixed}" if fixed else "",
                    desc,
                )
                if part
            )

            category = classify_category(
                title=title,
                service=pkg_name,
                port=None,
                cve_ids=cves,
                raw_category="outdated_software" if fixed or cves else None,
            )

            findings.append(
                NormalizedFinding(
                    asset=asset,
                    port=None,
                    protocol="tcp",
                    service="",
                    product=pkg_name,
                    version=installed,
                    title=title,
                    cve_ids=cves,
                    cvss=cvss_val,
                    severity=severity,
                    evidence=truncate_evidence(evidence),
                    category=category,
                    source_tool="trivy",
                    rule_id=vuln_id,
                    location=location,
                    cwe_ids=cwes,
                )
            )

    hosts = [NormalizedHostRecord(asset=asset, ports=[])] if asset.identity() else []
    coverage = ScanCoverage(
        scope="target_manifest",
        host_identities=[asset.identity()] if asset.identity() else [],
        targets=sorted(set(scanned_targets)),
        full_host_scan=False,
        complete=True,
    )
    return ParsedScanArtifact(
        source_tool="trivy",
        scanned_at=(
            parse_scan_timestamp(str(data.get("CreatedAt")))
            if data.get("CreatedAt")
            else None
        ),
        hosts=hosts,
        findings=findings,
        coverage=coverage,
    )
