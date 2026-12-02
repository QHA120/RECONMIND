from pathlib import Path

from reconmind.evidence_report import build_evidence_report, format_evidence_report_markdown
from reconmind.nmap_import import parse_nmap_xml, write_import_json

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


def test_evidence_markdown_escapes_untrusted_artifact_text(tmp_path: Path) -> None:
    payload = parse_nmap_xml(FIXTURE).payload
    payload["scan"]["scanner"] = "<script>alert(1)</script>"
    payload["hosts"][0]["ports"][0]["service"]["product"] = (
        "[click](javascript:alert(1)) | `injected`"
    )
    imported_path = tmp_path / "scan.json"
    write_import_json(payload, imported_path)

    report = format_evidence_report_markdown(build_evidence_report(imported_path))

    assert "&lt;script&gt;" in report
    assert r"\[click\]\(javascript:alert\(1\)\)" in report
    assert r"\|" in report
    assert r"\`injected\`" in report
