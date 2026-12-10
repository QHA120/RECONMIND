from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from reconmind.importers.detect import ImportValidationError
from reconmind.importers.pipeline import parse_scan_bytes

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.mark.parametrize(
    ("fixture_name", "expected_tool", "expected_findings", "expected_hosts"),
    [
        ("sample_nmap.xml", "nmap", 2, 1),
        ("sample_nessus.nessus", "nessus", 2, 1),
        ("sample_openvas.xml", "openvas", 1, 1),
        ("sample_burp.xml", "burp", 1, 1),
        ("sample_nuclei.jsonl", "nuclei", 2, 1),
        ("sample_trivy.json", "trivy", 1, 1),
        ("sample_nmap.json", "nmap_json", 1, 1),
        ("sample_reconmind_summary.json", "reconmind_json", 1, 1),
    ],
)
def test_fixture_imports_produce_expected_counts(
    fixture_name: str,
    expected_tool: str,
    expected_findings: int,
    expected_hosts: int,
) -> None:
    raw = (FIXTURES / fixture_name).read_bytes()
    parsed = parse_scan_bytes(raw)
    assert parsed.source_tool == expected_tool
    assert len(parsed.findings) == expected_findings
    assert len(parsed.hosts) == expected_hosts
    for finding in parsed.findings:
        assert finding.category in {
            "exposed_admin_service",
            "exposed_database",
            "outdated_software",
            "weak_tls",
            "default_credentials",
            "unnecessary_service",
            "missing_encryption",
            "injection",
            "misconfiguration",
            "info_disclosure",
            "other",
        }
        assert len(finding.evidence) <= 4096


def test_xxe_payload_rejected_with_validation_error() -> None:
    xxe_xml = b"""<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<nmaprun scanner="nmap"><host><address addr="&xxe;" addrtype="ipv4"/></host></nmaprun>"""
    with pytest.raises(ImportValidationError) as exc_info:
        parse_scan_bytes(xxe_xml)
    assert 400 <= exc_info.value.status_code < 500


def test_zip_bomb_and_oversized_file_rejected() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.xml", b"A" * 100_000)
    with pytest.raises(ImportValidationError) as zip_exc:
        parse_scan_bytes(buf.getvalue())
    assert zip_exc.value.code == "archive_not_allowed"
    assert 400 <= zip_exc.value.status_code < 500

    oversized = b"{" + (b" " * (51 * 1024 * 1024)) + b"}"
    with pytest.raises(ImportValidationError) as size_exc:
        parse_scan_bytes(oversized)
    assert size_exc.value.code == "file_too_large"
    assert size_exc.value.status_code == 413
