from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

MAX_IMPORT_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 500_000


class ImportValidationError(Exception):
    """Raised when an uploaded scan file is invalid, unsafe, or unsupported."""

    def __init__(self, code: str, message: str, *, status_code: int = 400) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


@dataclass(frozen=True)
class DetectedScan:
    source_tool: str
    raw_text: str
    xml_root: ET.Element | None = None
    json_data: dict | list | None = None
    jsonl_items: list[dict] | None = None


_ARCHIVE_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "ZIP archive"),
    (b"PK\x05\x06", "empty ZIP archive"),
    (b"PK\x07\x08", "spanned ZIP archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"Rar!", "RAR archive"),
    (b"BZh", "BZIP2 archive"),
    (b"\xfd7zXZ\x00", "XZ archive"),
)


def _reject_archives_and_binary(raw_bytes: bytes) -> None:
    if not raw_bytes:
        raise ImportValidationError("empty_file", "Uploaded scan file is empty.")

    if len(raw_bytes) > MAX_IMPORT_BYTES:
        raise ImportValidationError(
            "file_too_large",
            "Uploaded scan file exceeds the 50 MB limit.",
            status_code=413,
        )

    for magic, label in _ARCHIVE_SIGNATURES:
        if raw_bytes.startswith(magic):
            raise ImportValidationError(
                "archive_not_allowed",
                f"Compressed archives ({label}) are not permitted. Upload raw XML or JSON.",
            )

    if len(raw_bytes) > 265 and raw_bytes[257:262] == b"ustar":
        raise ImportValidationError(
            "archive_not_allowed",
            "TAR archives are not permitted. Upload raw XML or JSON.",
        )

    if b"\x00" in raw_bytes[:8192]:
        raise ImportValidationError(
            "binary_not_allowed",
            "Binary payloads are not permitted. Upload UTF-8 XML or JSON scan output.",
        )


_BARE_NMAP_DOCTYPE_RE = re.compile(r"<!DOCTYPE[ \t\r\n]+nmaprun[ \t\r\n]*>")


def _skip_xml_prolog_trivia(text: str, pos: int) -> int:
    length = len(text)
    while pos < length:
        while pos < length and text[pos] in " \t\r\n":
            pos += 1
        if text.startswith("<?", pos):
            end = text.find("?>", pos + 2)
            if end == -1:
                return pos
            pos = end + 2
        elif text.startswith("<!--", pos):
            end = text.find("-->", pos + 4)
            if end == -1:
                return pos
            pos = end + 4
        else:
            break
    return pos


def _strip_bare_nmap_doctype(raw_text: str) -> str:
    """Strip one bare <!DOCTYPE nmaprun> from the prolog before strict parsing."""
    pos = 1 if raw_text.startswith("\ufeff") else 0
    pos = _skip_xml_prolog_trivia(raw_text, pos)
    match = _BARE_NMAP_DOCTYPE_RE.match(raw_text, pos)
    if match is None:
        return raw_text

    after_pos = _skip_xml_prolog_trivia(raw_text, match.end())
    if not raw_text.startswith("<nmaprun", after_pos):
        return raw_text
    delim_pos = after_pos + len("<nmaprun")
    if delim_pos >= len(raw_text) or raw_text[delim_pos] not in " \t\r\n>/":
        return raw_text

    return raw_text[: match.start()] + raw_text[match.end() :]


def safe_parse_xml(raw_text: str) -> ET.Element:
    """Parse XML safely with defusedxml, blocking DTDs/entities and excessive nesting."""
    sanitized_text = _strip_bare_nmap_doctype(raw_text)
    try:
        root = SafeET.fromstring(
            sanitized_text,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except (ET.ParseError, DefusedXmlException) as exc:
        raise ImportValidationError(
            "malformed_xml",
            "Malformed or unsafe XML payload rejected.",
        ) from exc

    stack: list[tuple[ET.Element, int]] = [(root, 1)]
    element_count = 0
    while stack:
        elem, depth = stack.pop()
        element_count += 1
        if depth > MAX_XML_DEPTH:
            raise ImportValidationError(
                "xml_too_deep",
                f"XML exceeds the maximum nesting depth of {MAX_XML_DEPTH}.",
            )
        if element_count > MAX_XML_ELEMENTS:
            raise ImportValidationError(
                "xml_too_large",
                f"XML exceeds the maximum element count of {MAX_XML_ELEMENTS}.",
            )
        for child in elem:
            stack.append((child, depth + 1))

    return root


def detect_and_parse_raw(raw_bytes: bytes) -> DetectedScan:
    """Detect scan format strictly from content (never file extension)."""
    _reject_archives_and_binary(raw_bytes)

    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ImportValidationError(
            "invalid_encoding",
            "Uploaded scan file must be valid UTF-8 text.",
        ) from exc

    stripped = raw_text.lstrip()
    if not stripped:
        raise ImportValidationError("empty_file", "Uploaded scan file is empty.")

    # 1. XML formats
    if stripped.startswith("<"):
        root = safe_parse_xml(raw_text)
        tag = root.tag.split("}")[-1]

        if tag == "nmaprun":
            return DetectedScan(source_tool="nmap", raw_text=raw_text, xml_root=root)

        if tag in {"NessusClientData_v2", "NessusClientData"}:
            return DetectedScan(source_tool="nessus", raw_text=raw_text, xml_root=root)

        if tag == "issues" and (
            root.get("burpVersion") is not None or root.find("issue") is not None
        ):
            return DetectedScan(source_tool="burp", raw_text=raw_text, xml_root=root)

        if tag == "report" and (
            root.find(".//results/result") is not None
            or root.find(".//result") is not None
            or root.find("omp") is not None
            or root.find("gmp") is not None
        ):
            return DetectedScan(source_tool="openvas", raw_text=raw_text, xml_root=root)

        raise ImportValidationError(
            "unsupported_format",
            f"Unsupported XML report root element '{tag}'.",
        )

    # 2. JSON or JSONL formats
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(raw_text)
        except RecursionError as exc:
            raise ImportValidationError(
                "json_too_deep",
                "JSON payload exceeds maximum nesting depth.",
            ) from exc
        except json.JSONDecodeError:
            parsed = None

        if isinstance(parsed, dict):
            if "Results" in parsed and (
                "SchemaVersion" in parsed or "ArtifactName" in parsed
            ):
                return DetectedScan(source_tool="trivy", raw_text=raw_text, json_data=parsed)

            if "template-id" in parsed and (
                "matched-at" in parsed or "host" in parsed or "info" in parsed
            ):
                return DetectedScan(
                    source_tool="nuclei",
                    raw_text=raw_text,
                    jsonl_items=[parsed],
                )

            if isinstance(parsed.get("hosts"), list):
                scan_meta = parsed.get("scan") if isinstance(parsed.get("scan"), dict) else {}
                source_meta = (
                    parsed.get("source") if isinstance(parsed.get("source"), dict) else {}
                )
                scanner = str(scan_meta.get("scanner", "")).lower()
                source_type = str(source_meta.get("type", "")).lower()
                if scanner == "nmap" or source_type in {"nmap_xml", "nmap_json"}:
                    return DetectedScan(
                        source_tool="nmap_json",
                        raw_text=raw_text,
                        json_data=parsed,
                    )
                return DetectedScan(
                    source_tool="reconmind_json",
                    raw_text=raw_text,
                    json_data=parsed,
                )

            raise ImportValidationError(
                "unsupported_format",
                "JSON object does not match Trivy, Nuclei, Nmap JSON, or RECONMIND schema.",
            )

        if isinstance(parsed, list):
            if parsed and all(
                isinstance(item, dict) and "template-id" in item for item in parsed
            ):
                return DetectedScan(source_tool="nuclei", raw_text=raw_text, jsonl_items=parsed)
            raise ImportValidationError(
                "unsupported_format",
                "JSON array does not match supported scanner schemas.",
            )

        # Try JSONL (Nuclei JSON Lines)
        lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
        if lines:
            jsonl_items: list[dict] = []
            for line in lines:
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ImportValidationError(
                        "malformed_json",
                        "Malformed JSON or JSONL payload.",
                    ) from exc
                if not isinstance(item, dict) or "template-id" not in item:
                    raise ImportValidationError(
                        "unsupported_format",
                        "JSONL lines must be valid Nuclei JSON objects with 'template-id'.",
                    )
                jsonl_items.append(item)
            return DetectedScan(source_tool="nuclei", raw_text=raw_text, jsonl_items=jsonl_items)

    raise ImportValidationError(
        "unsupported_format",
        "Unrecognized scan file format. Supported: Nmap, Nessus, OpenVAS, Burp, Nuclei, Trivy.",
    )
