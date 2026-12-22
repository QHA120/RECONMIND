import json
from pathlib import Path

import pytest
from reconmind.cli import main
from reconmind.nmap_import import (
    InputValidationError,
    MalformedXMLError,
    parse_nmap_xml,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


def test_parse_host_and_service_data() -> None:
    result = parse_nmap_xml(FIXTURE)

    assert result.payload["scan"]["scanner"] == "nmap"
    assert result.payload["scan"]["runstats"]["hosts_total"] == "1"

    host = result.payload["hosts"][0]
    assert host["addresses"][0]["address"] == "192.0.2.10"

    ports = {entry["port"]: entry for entry in host["ports"]}
    assert ports[22]["service"]["name"] == "ssh"
    assert ports[22]["service"]["product"] == "OpenSSH"
    assert ports[80]["service"]["version"] == "1.24.0"


def test_malformed_xml_error(tmp_path: Path) -> None:
    bad_xml = tmp_path / "bad.xml"
    bad_xml.write_text("<nmaprun><host></nmaprun>", encoding="utf-8")

    with pytest.raises(MalformedXMLError):
        parse_nmap_xml(bad_xml)


def test_missing_input_error(tmp_path: Path) -> None:
    missing = tmp_path / "missing.xml"

    with pytest.raises(InputValidationError):
        parse_nmap_xml(missing)


def test_cli_writes_json_output(tmp_path: Path) -> None:
    output = tmp_path / "processed" / "scan.json"

    exit_code = main(
        [
            "import-nmap",
            "--input",
            str(FIXTURE),
            "--output",
            str(output),
        ]
    )

    assert exit_code == 0
    assert output.exists()
    assert '"hosts"' in output.read_text(encoding="utf-8")


def test_imported_scan_can_be_summarized_with_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    imported_path = tmp_path / "scan.json"
    import_exit_code = main(
        [
            "--log-level",
            "ERROR",
            "import-nmap",
            "--input",
            str(FIXTURE),
            "--output",
            str(imported_path),
        ]
    )
    assert import_exit_code == 0

    summarize_exit_code = main(
        [
            "--log-level",
            "ERROR",
            "summarize",
            "--input",
            str(imported_path),
            "--format",
            "json",
        ]
    )

    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert summarize_exit_code == 0
    assert captured.err == ""
    assert report["scan_metadata"]["scanner"] == "nmap"
    assert report["scan_metadata"]["source_type"] == "nmap_xml"
    assert report["scan_metadata"]["evidence_host_count"] == "1"
    assert report["hosts"][0]["open_ports"][0] == "22/tcp: ssh (OpenSSH 9.2p1)"


def test_output_directory_creation_failure(tmp_path: Path) -> None:
    fake_dir = tmp_path / "not_a_directory"
    fake_dir.write_text("block", encoding="utf-8")
    output = fake_dir / "scan.json"

    exit_code = main(
        [
            "import-nmap",
            "--input",
            str(FIXTURE),
            "--output",
            str(output),
        ]
    )

    assert exit_code == 2


def test_reject_non_xml_input(tmp_path: Path) -> None:
    input_file = tmp_path / "scan.txt"
    input_file.write_text("not xml", encoding="utf-8")
    output = tmp_path / "out.json"

    exit_code = main(
        [
            "import-nmap",
            "--input",
            str(input_file),
            "--output",
            str(output),
        ]
    )

    assert exit_code == 2


def test_reject_unsafe_xml_dtd(tmp_path: Path) -> None:
    unsafe_xml = tmp_path / "unsafe.xml"
    unsafe_xml.write_text(
        '<!DOCTYPE nmaprun [<!ENTITY example "unsafe">]>'
        '<nmaprun><host><status state="&example;"/></host></nmaprun>',
        encoding="utf-8",
    )

    with pytest.raises(MalformedXMLError):
        parse_nmap_xml(unsafe_xml)


def test_reject_oversized_xml(tmp_path: Path) -> None:
    from reconmind.nmap_import import MAX_XML_BYTES

    oversized_xml = tmp_path / "oversized.xml"
    oversized_xml.write_bytes(b" " * (MAX_XML_BYTES + 1))

    with pytest.raises(InputValidationError, match="maximum allowed size"):
        parse_nmap_xml(oversized_xml)


def test_imported_source_stores_filename_not_local_path() -> None:
    result = parse_nmap_xml(FIXTURE)

    assert result.payload["source"]["input_path"] == FIXTURE.name
    assert str(FIXTURE.parent) not in result.payload["source"]["input_path"]
