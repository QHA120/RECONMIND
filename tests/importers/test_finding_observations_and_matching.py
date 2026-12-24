from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from reconmind.api import create_app
from reconmind.enrichment.feeds import CveEnrichmentRecord, ThreatIntelFeedClient
from reconmind.importers.normalize import compute_observation_hash
from reconmind.importers.pipeline import _build_finding_index_entry, _match_incoming_finding
from reconmind.sqlite_data_client import (
    LOCAL_ORG_ID,
    LOCAL_PROJECT_ID,
    LOCAL_USER_ID,
    SQLiteDataClient,
)
from reconmind.v1.findings import _derive_effective_severity


def _upload(
    client: TestClient,
    filename: str,
    content: str | bytes,
    content_type: str = "application/xml",
) -> dict:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    resp = client.post(
        "/api/v1/scans/upload",
        data={"project_id": LOCAL_PROJECT_ID},
        files={"file": (filename, raw, content_type)},
    )
    assert resp.status_code in {200, 201}, f"{resp.status_code}: {resp.text}"
    return resp.json()


def _db_client(db_path: Path) -> SQLiteDataClient:
    return SQLiteDataClient(database_path=db_path)


def _list_findings(db_path: Path) -> list[dict]:
    return _db_client(db_path).org_request(
        "GET",
        "findings",
        access_token="local",
        params={
            "select": "*",
            "org_id": f"eq.{LOCAL_ORG_ID}",
            "project_id": f"eq.{LOCAL_PROJECT_ID}",
        },
    )


def _get_detail(client: TestClient, finding_id: str) -> dict:
    resp = client.get(f"/api/v1/findings/{finding_id}")
    assert resp.status_code == 200, f"{resp.status_code}: {resp.text}"
    return resp.json()


def _nmap_xml(
    *,
    start: int,
    services: str,
    hosts: list[tuple[str, list[tuple[int, str, str]]]],
    exit_status: str = "success",
) -> str:
    host_blocks: list[str] = []
    for ip, ports in hosts:
        port_blocks = "".join(
            f'<port protocol="tcp" portid="{p}"><state state="{st}"/>'
            f'<service name="{svc}"/></port>'
            for p, st, svc in ports
        )
        host_blocks.append(
            f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
            f'<ports>{port_blocks}</ports></host>'
        )
    return (
        f'<?xml version="1.0"?>'
        f'<nmaprun scanner="nmap" start="{start}">'
        f'<scaninfo type="syn" protocol="tcp" services="{services}"/>'
        f'{"".join(host_blocks)}'
        f'<runstats><finished exit="{exit_status}"/></runstats>'
        f'</nmaprun>'
    )


def _nessus_xml(
    *,
    host_ip: str,
    host_end_ts: int,
    items: list[dict],
) -> str:
    item_blocks: list[str] = []
    for item in items:
        cves = "".join(f"<cve>{c}</cve>" for c in item.get("cves", []))
        cvss = (
            f'<cvss3_base_score>{item["cvss"]}</cvss3_base_score>'
            if item.get("cvss") is not None
            else ""
        )
        syn = item.get("evidence", "Plugin synopsis")
        item_blocks.append(
            f'<ReportItem port="{item.get("port", 443)}" svc_name="{item.get("svc", "https")}" '
            f'protocol="{item.get("proto", "tcp")}" severity="{item.get("sev", 3)}" '
            f'pluginID="{item["plugin_id"]}" pluginName="{item["title"]}">'
            f'{cves}{cvss}<synopsis>{syn}</synopsis>'
            f'<plugin_output>{item.get("output", "")}</plugin_output></ReportItem>'
        )
    return (
        '<?xml version="1.0"?><NessusClientData_v2><Report name="Lab">'
        f'<ReportHost name="{host_ip}"><HostProperties>'
        f'<tag name="host-ip">{host_ip}</tag>'
        f'<tag name="HOST_END_TIMESTAMP">{host_end_ts}</tag>'
        f'</HostProperties>{"".join(item_blocks)}</ReportHost>'
        '</Report></NessusClientData_v2>'
    )


def _openvas_xml(
    *,
    scan_start: str,
    host_ip: str,
    results: list[dict],
) -> str:
    blocks: list[str] = []
    for res in results:
        cves_csv = ",".join(res.get("cves", []))
        cvss = res.get("cvss", "7.5")
        blocks.append(
            f'<result><host>{host_ip}</host><port>{res.get("port", "443/tcp")}</port>'
            f'<threat>{res.get("threat", "High")}</threat>'
            f'<description>{res.get("desc", "OpenVAS proof")}</description>'
            f'<nvt oid="{res["oid"]}"><name>{res["title"]}</name>'
            f'<cve>{cves_csv}</cve><cvss_base>{cvss}</cvss_base></nvt></result>'
        )
    return (
        f'<report><scan_start>{scan_start}</scan_start>'
        f'<host><ip>{host_ip}</ip></host>'
        f'<results>{"".join(blocks)}</results></report>'
    )


def _nuclei_jsonl(items: list[dict]) -> str:
    return "\n".join(json.dumps(item) for item in items) + "\n"


def _trivy_json(*, created_at: str, artifact: str, results: list[dict]) -> str:
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": artifact,
            "CreatedAt": created_at,
            "Results": results,
        }
    )


def test_cross_scanner_preserves_observations_and_exact_cve_merges(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        _upload(
            client,
            "nessus1.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700000000,
                items=[
                    {
                        "plugin_id": "10001",
                        "title": "TLS Library Flaw",
                        "cves": ["CVE-2024-1111"],
                        "cvss": 7.5,
                        "sev": 3,
                        "evidence": "Nessus proof text",
                    }
                ],
            ),
        )
        _upload(
            client,
            "openvas1.xml",
            _openvas_xml(
                scan_start="2023-11-14T22:30:00Z",
                host_ip="192.0.2.10",
                results=[
                    {
                        "oid": "1.3.6.1.4.1.25623.1.0.99999",
                        "title": "Remote TLS Check",
                        "cves": ["CVE-2024-1111"],
                        "cvss": "8.8",
                        "threat": "High",
                        "desc": "OpenVAS proof text",
                    }
                ],
            ),
        )

        rows = _list_findings(db_path)
        assert len(rows) == 1
        finding = rows[0]
        assert finding["observation_count"] == 2
        assert finding["source_tools"] == ["nessus", "openvas"]
        assert finding["cvss"] == 8.8
        assert finding["severity"] == "high"

        detail = _get_detail(client, finding["id"])
        assert len(detail["observations"]) == 2
        by_tool = {o["source_tool"]: o for o in detail["observations"]}
        assert by_tool["nessus"]["rule_id"] == "10001"
        assert "Nessus proof text" in by_tool["nessus"]["evidence"]
        assert by_tool["openvas"]["rule_id"] == "1.3.6.1.4.1.25623.1.0.99999"
        assert "OpenVAS proof text" in by_tool["openvas"]["evidence"]
        assert {s["source_tool"]: s["state"] for s in detail["source_states"]} == {
            "nessus": "open",
            "openvas": "open",
        }


def test_same_scan_distinct_rules_sharing_cve_both_retained(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        _upload(
            client,
            "nessus_multi.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700000000,
                items=[
                    {
                        "plugin_id": "20001",
                        "title": "Banner Version Check",
                        "cves": ["CVE-2024-2222"],
                        "evidence": "Evidence from plugin 20001",
                    },
                    {
                        "plugin_id": "20002",
                        "title": "Active Exploit Check",
                        "cves": ["CVE-2024-2222"],
                        "evidence": "Evidence from plugin 20002",
                    },
                ],
            ),
        )

        rows = _list_findings(db_path)
        assert len(rows) == 1
        assert rows[0]["observation_count"] == 2
        detail = _get_detail(client, rows[0]["id"])
        assert {o["rule_id"] for o in detail["observations"]} == {"20001", "20002"}


def test_cross_scanner_and_coverage_guards_prevent_false_fixes(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        _upload(
            client,
            "nmap1.xml",
            _nmap_xml(
                start=1700000000,
                services="22,80",
                hosts=[("192.0.2.10", [(22, "open", "ssh"), (80, "open", "http")])],
            ),
        )
        by_port = {f["port"]: f["id"] for f in _list_findings(db_path)}
        assert set(by_port.keys()) == {22, 80}

        # Different scanner on same host never closes Nmap findings.
        _upload(
            client,
            "nessus_other.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700001000,
                items=[
                    {
                        "plugin_id": "55555",
                        "port": 443,
                        "svc": "https",
                        "title": "TLS Info",
                        "sev": 0,
                        "evidence": "Different scanner",
                    }
                ],
            ),
        )
        for pid in by_port.values():
            assert _get_detail(client, pid)["finding"]["status"] == "open"

        # Partial Nmap rescan covering only port 80 leaves port 22 open.
        _upload(
            client,
            "nmap_partial.xml",
            _nmap_xml(
                start=1700003600,
                services="80",
                hosts=[("192.0.2.10", [(80, "open", "http")])],
            ),
        )
        assert _get_detail(client, by_port[22])["finding"]["status"] == "open"
        assert _get_detail(client, by_port[80])["finding"]["status"] == "open"

        # Full covering Nmap rescan showing port 22 closed marks port 22 fixed.
        closing = _upload(
            client,
            "nmap_close_22.xml",
            _nmap_xml(
                start=1700007200,
                services="22,80",
                hosts=[("192.0.2.10", [(22, "closed", "ssh"), (80, "open", "http")])],
            ),
        )
        detail_22 = _get_detail(client, by_port[22])
        assert detail_22["finding"]["status"] == "fixed"
        assert any(
            ev["type"] == "fixed"
            and ev["scan_id"] == closing["scan_id"]
            and "nmap" in (ev["note"] or "")
            for ev in detail_22["events"]
        )
        assert _get_detail(client, by_port[80])["finding"]["status"] == "open"

        # Incomplete Nmap scan (exit="error") never closes port 80.
        _upload(
            client,
            "nmap_incomplete.xml",
            _nmap_xml(
                start=1700010800,
                services="22,80",
                hosts=[("192.0.2.10", [(80, "closed", "http")])],
                exit_status="error",
            ),
        )
        assert _get_detail(client, by_port[80])["finding"]["status"] == "open"

        # Unrelated host scan never flips host A to not_seen.
        _upload(
            client,
            "nmap_host_b.xml",
            _nmap_xml(
                start=1700014400,
                services="80",
                hosts=[("192.0.2.20", [(80, "open", "http")])],
            ),
        )
        assert _get_detail(client, by_port[80])["finding"]["status"] == "open"


def test_multi_scanner_clearance_and_regression(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        _upload(
            client,
            "n1.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700000000,
                items=[{"plugin_id": "30001", "title": "Shared Flaw", "cves": ["CVE-2024-3333"]}],
            ),
        )
        _upload(
            client,
            "o1.xml",
            _openvas_xml(
                scan_start="2023-11-14T22:13:20Z",
                host_ip="192.0.2.10",
                results=[{"oid": "1.2.3.4", "title": "Shared Flaw NVT", "cves": ["CVE-2024-3333"]}],
            ),
        )
        fid = _list_findings(db_path)[0]["id"]

        # Nessus clears it, OpenVAS has not -> canonical finding stays open.
        _upload(
            client,
            "n2_clean.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700003600,
                items=[{"plugin_id": "99999", "port": 80, "title": "Info Banner", "sev": 0}],
            ),
        )
        d1 = _get_detail(client, fid)
        assert d1["finding"]["status"] == "open"
        assert {s["source_tool"]: s["state"] for s in d1["source_states"]} == {
            "nessus": "fixed",
            "openvas": "open",
        }

        # OpenVAS clears it too -> canonical finding transitions to fixed.
        _upload(
            client,
            "o2_clean.xml",
            _openvas_xml(
                scan_start="2023-11-14T23:30:00Z",
                host_ip="192.0.2.10",
                results=[
                    {
                        "oid": "9.9.9.9",
                        "port": "80/tcp",
                        "title": "OpenVAS Info",
                        "threat": "Log",
                        "cvss": "0.0",
                    }
                ],
            ),
        )
        d2 = _get_detail(client, fid)
        assert d2["finding"]["status"] == "fixed"

        # Later Nessus scan re-detects it -> reopens with regressed event.
        _upload(
            client,
            "n3_regressed.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700010800,
                items=[{"plugin_id": "30001", "title": "Shared Flaw", "cves": ["CVE-2024-3333"]}],
            ),
        )
        d3 = _get_detail(client, fid)
        assert d3["finding"]["status"] == "open"
        assert any(ev["type"] == "regressed" for ev in d3["events"])


def test_out_of_order_import_and_manual_status_overrides(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        newer = _upload(
            client,
            "n_new.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700020000,
                items=[
                    {
                        "plugin_id": "40001",
                        "title": "Ordered Flaw",
                        "cves": ["CVE-2024-4444"],
                        "evidence": "newer proof",
                    },
                    {
                        "plugin_id": "40002",
                        "port": 8443,
                        "title": "False Pos Candidate",
                        "cves": ["CVE-2024-4445"],
                        "evidence": "fp proof",
                    },
                ],
            ),
        )
        by_cve = {f["cve_ids"][0]: f["id"] for f in _list_findings(db_path)}
        fid_order = by_cve["CVE-2024-4444"]
        fid_fp = by_cve["CVE-2024-4445"]

        # Older clean scan never closes newer finding.
        _upload(
            client,
            "n_old_clean.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700010000,
                items=[{"plugin_id": "99990", "port": 80, "title": "Other Info", "sev": 0}],
            ),
        )
        assert _get_detail(client, fid_order)["finding"]["status"] == "open"

        # Older positive scan adds historical observation without replacing newer evidence.
        _upload(
            client,
            "n_old_obs.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700015000,
                items=[
                    {
                        "plugin_id": "40001",
                        "title": "Ordered Flaw",
                        "cves": ["CVE-2024-4444"],
                        "evidence": "older proof",
                    }
                ],
            ),
        )
        d_order = _get_detail(client, fid_order)
        assert d_order["finding"]["evidence"] == "newer proof"
        assert d_order["finding"]["last_scan_id"] == newer["scan_id"]
        assert d_order["finding"]["observation_count"] == 2
        assert any(ev["type"] == "historical_observation" for ev in d_order["events"])

        # Manual false_positive survives newer re-detection.
        fp_patch = client.patch(
            f"/api/v1/findings/{fid_fp}",
            json={"status": "false_positive", "note": "Mitigated at WAF"},
        )
        assert fp_patch.status_code == 200
        assert fp_patch.json()["finding"]["status_source"] == "manual"

        # Manual fixed resists older scan and reopens on future post-fix detection.
        fix_patch = client.patch(
            f"/api/v1/findings/{fid_order}",
            json={"status": "fixed", "note": "Patched manually"},
        )
        assert fix_patch.status_code == 200
        assert fix_patch.json()["finding"]["status_source"] == "manual"

        _upload(
            client,
            "n_pre_fix.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700025000,
                items=[
                    {"plugin_id": "40001", "title": "Ordered Flaw", "cves": ["CVE-2024-4444"]},
                    {
                        "plugin_id": "40002",
                        "port": 8443,
                        "title": "False Pos Candidate",
                        "cves": ["CVE-2024-4445"],
                    },
                ],
            ),
        )
        assert _get_detail(client, fid_order)["finding"]["status"] == "fixed"
        assert _get_detail(client, fid_fp)["finding"]["status"] == "false_positive"

        _upload(
            client,
            "n_future.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=4070908800,  # 2099-01-01T00:00:00Z
                items=[
                    {"plugin_id": "40001", "title": "Ordered Flaw", "cves": ["CVE-2024-4444"]},
                    {
                        "plugin_id": "40002",
                        "port": 8443,
                        "title": "False Pos Candidate",
                        "cves": ["CVE-2024-4445"],
                    },
                ],
            ),
        )
        assert _get_detail(client, fid_order)["finding"]["status"] == "open"
        assert _get_detail(client, fid_fp)["finding"]["status"] == "false_positive"


def test_conservative_matching_and_duplicate_flagging(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        # Reordered multi-CVE set merges; partial overlap stays separate and flags duplicate.
        _upload(
            client,
            "n_set1.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=1700000000,
                items=[
                    {
                        "plugin_id": "50001",
                        "port": 443,
                        "title": "Bundle A",
                        "cves": ["CVE-2024-1001", "CVE-2024-1002"],
                    }
                ],
            ),
        )
        _upload(
            client,
            "o_set2.xml",
            _openvas_xml(
                scan_start="2023-11-14T22:20:00Z",
                host_ip="192.0.2.10",
                results=[
                    {
                        "oid": "1.2.3.500",
                        "port": "443/tcp",
                        "title": "Bundle B Reordered",
                        "cves": ["CVE-2024-1002", "CVE-2024-1001"],
                    },
                    {
                        "oid": "1.2.3.501",
                        "port": "443/tcp",
                        "title": "Single Subset",
                        "cves": ["CVE-2024-1001"],
                    },
                    {
                        "oid": "1.2.3.502",
                        "port": "8443/tcp",
                        "title": "Different Port",
                        "cves": ["CVE-2024-1001"],
                    },
                ],
            ),
        )

        rows = _list_findings(db_path)
        assert len(rows) == 3
        by_key = {(f["port"], tuple(f["cve_ids"])): f for f in rows}
        bundle = by_key[(443, ("CVE-2024-1001", "CVE-2024-1002"))]
        subset = by_key[(443, ("CVE-2024-1001",))]
        other_port = by_key[(8443, ("CVE-2024-1001",))]

        assert bundle["observation_count"] == 2
        assert subset["id"] in bundle["possible_duplicate_ids"]
        assert bundle["id"] in subset["possible_duplicate_ids"]
        assert other_port["possible_duplicate_ids"] == []

        # Nuclei different paths stay separate, flagged as duplicates, and never auto-close.
        _upload(
            client,
            "nuclei1.jsonl",
            _nuclei_jsonl(
                [
                    {
                        "template-id": "CVE-2024-9000",
                        "info": {"name": "Path Flaw", "severity": "high"},
                        "ip": "192.0.2.30",
                        "matched-at": "https://192.0.2.30/admin",
                        "timestamp": "2023-11-15T00:00:00Z",
                    },
                    {
                        "template-id": "CVE-2024-9000",
                        "info": {"name": "Path Flaw", "severity": "high"},
                        "ip": "192.0.2.30",
                        "matched-at": "https://192.0.2.30/login",
                        "timestamp": "2023-11-15T00:00:00Z",
                    },
                ]
            ),
            content_type="application/jsonl",
        )
        _upload(
            client,
            "nuclei2.jsonl",
            _nuclei_jsonl(
                [
                    {
                        "template-id": "tech-detect",
                        "info": {"name": "Tech Detect", "severity": "info"},
                        "ip": "192.0.2.30",
                        "matched-at": "https://192.0.2.30/health",
                        "timestamp": "2023-11-16T00:00:00Z",
                    }
                ]
            ),
            content_type="application/jsonl",
        )
        n_rows = [f for f in _list_findings(db_path) if "CVE-2024-9000" in f["cve_ids"]]
        assert len(n_rows) == 2
        assert all(f["status"] == "open" for f in n_rows)
        assert n_rows[0]["id"] in n_rows[1]["possible_duplicate_ids"]

    # port=None and port=0 produce distinct observation hashes.
    h_none = compute_observation_hash(
        source_tool="trivy", asset_id="a1", protocol="tcp", port=None,
        rule_id="CVE-2024-0001", location="", cve_ids=["CVE-2024-0001"], title="T", evidence="E",
    )
    h_zero = compute_observation_hash(
        source_tool="trivy", asset_id="a1", protocol="tcp", port=0,
        rule_id="CVE-2024-0001", location="", cve_ids=["CVE-2024-0001"], title="T", evidence="E",
    )
    assert h_none != h_zero

    # Ambiguous Tier 2 candidates never auto-merge.
    e1 = _build_finding_index_entry(
        {
            "id": "f1", "asset_id": "a1", "protocol": "tcp", "port": 443,
            "cve_ids": ["CVE-2024-7777"], "title": "One",
        },
        [{
            "source_tool": "nessus", "rule_id": "1", "location": "",
            "title": "One", "cve_ids": ["CVE-2024-7777"],
        }],
    )
    e2 = _build_finding_index_entry(
        {
            "id": "f2", "asset_id": "a1", "protocol": "tcp", "port": 443,
            "cve_ids": ["CVE-2024-7777"], "title": "Two",
        },
        [{
            "source_tool": "nessus", "rule_id": "2", "location": "",
            "title": "Two", "cve_ids": ["CVE-2024-7777"],
        }],
    )
    matched, reason, dups = _match_incoming_finding(
        bucket=[e1, e2],
        tool="openvas",
        rule_id="9.9",
        loc="",
        norm_title="three",
        cve_set=frozenset({"CVE-2024-7777"}),
        cwe_set=frozenset(),
    )
    assert matched is None
    assert reason == "ambiguous_new"
    assert set(dups) == {"f1", "f2"}


def test_trivy_target_manifest_coverage(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        _upload(
            client,
            "trivy1.json",
            _trivy_json(
                created_at="2023-11-15T00:00:00Z",
                artifact="demo-image:1.0",
                results=[
                    {
                        "Target": "app-target",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-5555",
                                "PkgName": "openssl",
                                "InstalledVersion": "1.1.1",
                                "Severity": "HIGH",
                                "Title": "OpenSSL bug",
                            }
                        ],
                    },
                    {
                        "Target": "os-target",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-6666",
                                "PkgName": "curl",
                                "InstalledVersion": "7.0",
                                "Severity": "MEDIUM",
                                "Title": "Curl bug",
                            }
                        ],
                    },
                ],
            ),
            content_type="application/json",
        )
        by_cve = {f["cve_ids"][0]: f["id"] for f in _list_findings(db_path)}

        # Rescan covers app-target cleanly and omits os-target.
        _upload(
            client,
            "trivy2.json",
            _trivy_json(
                created_at="2023-11-16T00:00:00Z",
                artifact="demo-image:1.0",
                results=[{"Target": "app-target", "Vulnerabilities": []}],
            ),
            content_type="application/json",
        )
        assert _get_detail(client, by_cve["CVE-2024-5555"])["finding"]["status"] == "fixed"
        assert _get_detail(client, by_cve["CVE-2024-6666"])["finding"]["status"] == "open"


def test_legacy_sqlite_migration_backfills_observations_and_source_state(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE v1_organizations (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, plan TEXT NOT NULL DEFAULT 'free',
            retention_days INTEGER NOT NULL DEFAULT 90, ai_mode TEXT NOT NULL DEFAULT 'off',
            branding TEXT NOT NULL DEFAULT '{}', score_weights TEXT NOT NULL DEFAULT '{}',
            created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE v1_projects (
            id TEXT PRIMARY KEY, org_id TEXT NOT NULL, name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE v1_scans (
            id TEXT PRIMARY KEY, org_id TEXT NOT NULL, project_id TEXT NOT NULL,
            source_tool TEXT NOT NULL, original_filename TEXT NOT NULL DEFAULT '',
            file_hash TEXT NOT NULL, scanned_at TEXT, storage_path TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'completed', finding_count INTEGER NOT NULL DEFAULT 0,
            asset_count INTEGER NOT NULL DEFAULT 0,
            enrichment_status TEXT NOT NULL DEFAULT 'pending',
            created_by TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE v1_assets (
            id TEXT PRIMARY KEY, org_id TEXT NOT NULL, ip TEXT, hostname TEXT, os TEXT,
            owner TEXT, criticality INTEGER NOT NULL DEFAULT 3,
            exposure TEXT NOT NULL DEFAULT 'unknown',
            tags TEXT NOT NULL DEFAULT '[]', services TEXT NOT NULL DEFAULT '[]',
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE v1_findings (
            id TEXT PRIMARY KEY, org_id TEXT NOT NULL,
            project_id TEXT NOT NULL, asset_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL, title TEXT NOT NULL, port INTEGER,
            protocol TEXT NOT NULL DEFAULT 'tcp',
            service TEXT NOT NULL DEFAULT '', product TEXT NOT NULL DEFAULT '',
            version TEXT NOT NULL DEFAULT '',
            cve_ids TEXT NOT NULL DEFAULT '[]', cvss REAL, severity TEXT NOT NULL DEFAULT 'info',
            evidence TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
            status_note TEXT,
            first_scan_id TEXT NOT NULL, last_scan_id TEXT NOT NULL,
            priority_score REAL NOT NULL DEFAULT 0,
            in_kev INTEGER NOT NULL DEFAULT 0, epss REAL NOT NULL DEFAULT 0,
            epss_percentile REAL NOT NULL DEFAULT 0,
            techniques TEXT NOT NULL DEFAULT '[]', category TEXT NOT NULL DEFAULT 'other',
            source_tool TEXT NOT NULL DEFAULT 'unknown', score_breakdown TEXT NOT NULL DEFAULT '{}',
            enrichment_status TEXT NOT NULL DEFAULT 'pending', enriched_at TEXT,
            cwe_ids TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        """
    )
    ts = "2023-11-14T22:00:00+00:00"
    conn.execute(
        "INSERT INTO v1_organizations VALUES (?, 'Local', 'team', 90, 'off', '{}', '{}', ?, ?, ?)",
        (LOCAL_ORG_ID, LOCAL_USER_ID, ts, ts),
    )
    conn.execute(
        "INSERT INTO v1_projects VALUES (?, ?, 'Default Project', '', ?, ?, ?)",
        (LOCAL_PROJECT_ID, LOCAL_ORG_ID, LOCAL_USER_ID, ts, ts),
    )
    conn.execute(
        "INSERT INTO v1_scans VALUES "
        "('scan-1', ?, ?, 'nmap', 'old.xml', 'hash1', ?, '', "
        "'completed', 1, 1, 'pending', ?, ?)",
        (LOCAL_ORG_ID, LOCAL_PROJECT_ID, ts, LOCAL_USER_ID, ts),
    )
    conn.execute(
        "INSERT INTO v1_assets VALUES "
        "('asset-1', ?, '192.0.2.99', NULL, NULL, NULL, 3, 'unknown', "
        "'[]', '[]', ?, ?, ?, ?)",
        (LOCAL_ORG_ID, ts, ts, ts, ts),
    )
    conn.execute(
        """
        INSERT INTO v1_findings (
            id, org_id, project_id, asset_id, fingerprint, title, port, protocol,
            service, product, version, cve_ids, cvss, severity, evidence, status,
            first_scan_id, last_scan_id, source_tool, created_at, updated_at
        ) VALUES ('find-1', ?, ?, 'asset-1', 'fp-1', 'Legacy SSH', 22, 'tcp',
                  'ssh', '', '', '[]', NULL, 'medium', 'legacy evidence', 'open',
                  'scan-1', 'scan-1', 'nmap', ?, ?)
        """,
        (LOCAL_ORG_ID, LOCAL_PROJECT_ID, ts, ts),
    )
    conn.commit()
    conn.close()

    # Open twice to confirm migration and backfill are idempotent.
    for _ in range(2):
        client = SQLiteDataClient(database_path=db_path)
        rows = client.org_request("GET", "findings", access_token="local", params={"select": "*"})
        assert len(rows) == 1
        assert rows[0]["observation_count"] == 1
        assert rows[0]["source_tools"] == ["nmap"]
        assert rows[0]["status_source"] == "auto"
        assert rows[0]["match_reason"] == "backfill"
        obs = client.org_request(
            "GET", "finding_observations", access_token="local", params={"select": "*"}
        )
        assert len(obs) == 1
        assert obs[0]["match_reason"] == "backfill"
        assert obs[0]["evidence"] == "legacy evidence"
        states = client.org_request(
            "GET", "finding_source_state", access_token="local", params={"select": "*"}
        )
        assert len(states) == 1
        assert states[0]["source_tool"] == "nmap"
        assert states[0]["state"] == "open"

    # Simulate an already-migrated DB where match_reason remained empty while
    # ensuring non-empty match_reason values are preserved.
    repair_conn = sqlite3.connect(db_path)
    repair_conn.execute("UPDATE v1_findings SET match_reason = '' WHERE id = 'find-1'")
    repair_conn.execute(
        """
        INSERT INTO v1_findings (
            id, org_id, project_id, asset_id, fingerprint, title, port, protocol,
            service, product, version, cve_ids, cvss, severity, evidence, status,
            first_scan_id, last_scan_id, source_tool, source_tools,
            observation_count, match_reason, created_at, updated_at
        ) VALUES ('find-2', ?, ?, 'asset-1', 'fp-2', 'Existing Match', 443, 'tcp',
                  'https', '', '', '[]', NULL, 'low', 'ev', 'open',
                  'scan-1', 'scan-1', 'nmap', '["nmap"]', 1, 'exact_cve', ?, ?)
        """,
        (LOCAL_ORG_ID, LOCAL_PROJECT_ID, ts, ts),
    )
    repair_conn.execute(
        """
        INSERT INTO v1_finding_observations (
            id, org_id, project_id, finding_id, scan_id, asset_id,
            source_tool, title, severity, evidence, match_reason,
            observed_at, obs_hash, created_at
        ) VALUES ('obs-2', ?, ?, 'find-2', 'scan-1', 'asset-1',
                  'nmap', 'Existing Match', 'low', 'ev', 'backfill', ?, 'hash-2', ?)
        """,
        (LOCAL_ORG_ID, LOCAL_PROJECT_ID, ts, ts),
    )
    repair_conn.commit()
    repair_conn.close()

    repaired_client = SQLiteDataClient(database_path=db_path)
    repaired_rows = {
        r["id"]: r
        for r in repaired_client.org_request(
            "GET", "findings", access_token="local", params={"select": "*"}
        )
    }
    assert repaired_rows["find-1"]["match_reason"] == "backfill"
    assert repaired_rows["find-2"]["match_reason"] == "exact_cve"


def test_multiscanner_historical_cve_merge_and_enrichment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    fake_intel: dict[str, CveEnrichmentRecord] = {
        "CVE-2024-1111": CveEnrichmentRecord(
            cve_id="CVE-2024-1111",
            cvss=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            in_kev=False,
            epss=0.12,
            epss_percentile=0.65,
            description="Baseline TLS library flaw",
            cwe_ids=["CWE-295"],
            references_json=[],
            fetched_at=now_iso,
            from_cache=False,
            feed_status="complete",
        ),
        "CVE-2024-2222": CveEnrichmentRecord(
            cve_id="CVE-2024-2222",
            cvss=6.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            in_kev=False,
            epss=0.05,
            epss_percentile=0.40,
            description="Related TLS metadata leak",
            cwe_ids=["CWE-200"],
            references_json=[],
            fetched_at=now_iso,
            from_cache=False,
            feed_status="complete",
        ),
        "CVE-2024-9999": CveEnrichmentRecord(
            cve_id="CVE-2024-9999",
            cvss=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            in_kev=True,
            kev_due_date="2025-01-15",
            kev_ransomware_use="Known",
            epss=0.92,
            epss_percentile=0.99,
            description="Critical KEV added by older historical scan",
            cwe_ids=["CWE-89"],
            references_json=[],
            fetched_at=now_iso,
            from_cache=False,
            feed_status="complete",
        ),
    }

    lookups: list[str] = []
    orig_init = ThreatIntelFeedClient.__init__

    def _fake_init(
        self: ThreatIntelFeedClient,
        *args: object,
        **kwargs: object,
    ) -> None:
        orig_init(self, *args, **kwargs)
        self.enabled = True

    def _fake_lookup(self: ThreatIntelFeedClient, cve_id: str) -> CveEnrichmentRecord:
        norm = cve_id.strip().upper()
        lookups.append(norm)
        assert norm in fake_intel, f"Unexpected CVE lookup: {norm}"
        return fake_intel[norm]

    monkeypatch.setenv("RECONMIND_ENRICHMENT_ENABLED", "true")
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.setattr(ThreatIntelFeedClient, "__init__", _fake_init)
    monkeypatch.setattr(ThreatIntelFeedClient, "lookup_cve", _fake_lookup)

    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 1. Newer Nessus scan creates baseline Finding A with CVE-2024-1111.
        ts_newer = int(datetime(2025, 6, 15, 12, 0, tzinfo=timezone.utc).timestamp())
        up1 = _upload(
            client,
            "nessus-newer.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=ts_newer,
                items=[
                    {
                        "plugin_id": "10001",
                        "title": "TLS Library Flaw",
                        "cves": ["CVE-2024-1111"],
                        "cvss": 7.5,
                        "sev": 3,
                        "evidence": "Nessus newer baseline proof",
                    }
                ],
            ),
        )
        scan_1 = up1["scan_id"]
        assert "CVE-2024-1111" in lookups

        # 2. Older OpenVAS scan merges exact CVE (Tier 2) and flags partial overlap (Tier 3).
        _upload(
            client,
            "openvas-older.xml",
            _openvas_xml(
                scan_start="2024-06-01T12:00:00Z",
                host_ip="192.0.2.10",
                results=[
                    {
                        "oid": "1.3.6.1.4.1.25623.1.0.99999",
                        "title": "Remote TLS Check",
                        "cves": ["CVE-2024-1111"],
                        "cvss": "8.8",
                        "threat": "High",
                        "desc": "OpenVAS exact-CVE proof",
                    },
                    {
                        "oid": "1.3.6.1.4.1.25623.1.0.88888",
                        "title": "Bundled TLS Advisories",
                        "cves": ["CVE-2024-1111", "CVE-2024-2222"],
                        "cvss": "7.0",
                        "threat": "High",
                        "desc": "OpenVAS partial-overlap proof",
                    },
                ],
            ),
        )

        pre_rows = _list_findings(db_path)
        assert len(pre_rows) == 2
        finding_a_pre = next(r for r in pre_rows if "nessus" in r["source_tools"])
        finding_b_pre = next(r for r in pre_rows if r["id"] != finding_a_pre["id"])
        score_before = float(finding_a_pre["priority_score"] or 0.0)
        assert finding_a_pre["source_tools"] == ["nessus", "openvas"]
        assert finding_a_pre["observation_count"] == 2
        assert finding_a_pre["last_scan_id"] == scan_1
        assert finding_a_pre["in_kev"] is False
        assert finding_a_pre["severity"] == "high"
        assert finding_a_pre["possible_duplicate_ids"] == [finding_b_pre["id"]]
        assert finding_b_pre["possible_duplicate_ids"] == [finding_a_pre["id"]]
        assert finding_b_pre["source_tools"] == ["openvas"]
        assert finding_b_pre["match_reason"] == "new"

        # 3. Oldest Nessus scan (Tier 1a) adds CVE-2024-9999 without moving last_scan_id.
        lookups_before_3 = len(lookups)
        ts_oldest = int(datetime(2024, 3, 1, 12, 0, tzinfo=timezone.utc).timestamp())
        up3 = _upload(
            client,
            "nessus-oldest-extra-cve.nessus",
            _nessus_xml(
                host_ip="192.0.2.10",
                host_end_ts=ts_oldest,
                items=[
                    {
                        "plugin_id": "10001",
                        "title": "TLS Library Flaw",
                        "cves": ["CVE-2024-1111", "CVE-2024-9999"],
                        "cvss": 7.5,
                        "sev": 3,
                        "evidence": "Nessus oldest scan introducing CVE-2024-9999",
                    }
                ],
            ),
        )
        scan_3 = up3["scan_id"]
        assert "CVE-2024-9999" in lookups[lookups_before_3:]

        detail_a = _get_detail(client, finding_a_pre["id"])
        fa = detail_a["finding"]
        assert fa["last_scan_id"] == scan_1
        assert fa["source_tools"] == ["nessus", "openvas"]
        assert fa["observation_count"] == 3
        assert fa["cve_ids"] == ["CVE-2024-1111", "CVE-2024-9999"]
        assert fa["cwe_ids"] == ["CWE-295", "CWE-89"]
        assert fa["in_kev"] is True
        assert fa["cvss"] == 9.8
        assert fa["epss"] == 0.92
        # Keep scanner-reported severity unchanged; risk signals update priority_score.
        assert fa["severity"] == "high"
        assert fa["effective_severity"] == "critical"
        assert fa["severity_source"] == "cvss"
        assert float(fa["priority_score"]) > score_before
        assert {s["source_tool"]: s["state"] for s in detail_a["source_states"]} == {
            "nessus": "open",
            "openvas": "open",
        }
        assert sorted(o["match_reason"] for o in detail_a["observations"]) == [
            "exact_cve_service",
            "exact_same_scanner",
            "new",
        ]

        detail_b = _get_detail(client, finding_b_pre["id"])
        fb = detail_b["finding"]
        assert fb["severity"] == "high"
        assert fb["effective_severity"] == "high"
        assert fb["severity_source"] == "scanner"
        assert fb["possible_duplicate_ids"] == [fa["id"]]
        assert fa["possible_duplicate_ids"] == [fb["id"]]

        list_resp = client.get("/api/v1/findings")
        assert list_resp.status_code == 200, list_resp.text
        listed_by_id = {r["id"]: r for r in list_resp.json()["findings"]}
        assert listed_by_id[fa["id"]]["severity"] == "high"
        assert listed_by_id[fa["id"]]["effective_severity"] == "critical"
        assert listed_by_id[fa["id"]]["severity_source"] == "cvss"
        assert listed_by_id[fb["id"]]["severity"] == "high"
        assert listed_by_id[fb["id"]]["effective_severity"] == "high"
        assert listed_by_id[fb["id"]]["severity_source"] == "scanner"

        enrich_resp = client.post(f"/api/v1/findings/{fa['id']}/enrich")
        assert enrich_resp.status_code == 200, enrich_resp.text
        enriched_finding = enrich_resp.json()["finding"]
        assert enriched_finding["severity"] == "high"
        assert enriched_finding["effective_severity"] == "critical"
        assert enriched_finding["severity_source"] == "cvss"

        scan_3_row = client.get(f"/api/v1/scans/{scan_3}").json()["scan"]
        assert scan_3_row["enrichment_status"] == "complete"

        re_enrich = client.post(f"/api/v1/scans/{scan_3}/enrich")
        assert re_enrich.status_code == 200, re_enrich.text
        re_body = re_enrich.json()
        assert re_body["enrichment_status"] == "complete"
        assert re_body["enriched_findings"] == 1


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"severity": "high", "cvss": 9.8}, ("critical", "cvss")),
        ({"severity": "high", "cvss": 9.0}, ("critical", "cvss")),
        ({"severity": "high", "cvss": 8.9}, ("high", "scanner")),
        ({"severity": "high", "cvss": 5.0}, ("high", "scanner")),
        ({"severity": "medium", "cvss": None}, ("medium", "scanner")),
        ({"severity": "low", "cvss": 4.0}, ("medium", "cvss")),
        ({"severity": "info", "cvss": 0.0}, ("info", "scanner")),
        ({"severity": "info", "cvss": 0.1}, ("low", "cvss")),
        ({"severity": "medium", "cvss": "not-a-number"}, ("medium", "scanner")),
        ({"severity": None, "cvss": 9.1}, ("critical", "cvss")),
        ({"severity": "high", "cvss": None, "in_kev": True}, ("high", "scanner")),
    ],
)
def test_derive_effective_severity_monotonic_rules(
    row: dict[str, object],
    expected: tuple[str, str],
) -> None:
    assert _derive_effective_severity(row) == expected
