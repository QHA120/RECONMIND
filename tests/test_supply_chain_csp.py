from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient
from reconmind.api import create_app

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "web"

EXPECTED_SHARED_DIRECTIVES = (
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self'",
    "connect-src 'self'",
    "worker-src 'none'",
    "media-src 'none'",
    "manifest-src 'self'",
    "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
)

BANNED_CSP_TOKENS = (
    "unsafe-inline",
    "unsafe-eval",
    "cdn.jsdelivr",
    "googleapis",
    "gstatic",
    "unpkg",
    "cdnjs",
)


def test_web_assets_contain_no_external_urls_or_cdns() -> None:
    url_re = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)
    proto_rel_re = re.compile(r"(?:src|href)\s*=\s*[\"']//", re.IGNORECASE)

    offenders: list[str] = []
    for asset in sorted(WEB_DIR.rglob("*")):
        if not asset.is_file():
            continue
        text = asset.read_text(encoding="utf-8")
        for match in url_re.findall(text):
            if match.startswith("http://www.w3.org/"):
                continue
            offenders.append(f"{asset.relative_to(ROOT)}: {match}")
        if proto_rel_re.search(text):
            offenders.append(f"{asset.relative_to(ROOT)}: protocol-relative URL")

    assert offenders == []


def test_index_html_has_no_inline_scripts_styles_or_handlers() -> None:
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")

    # No inline <style> blocks, style= attributes, or inline event handlers.
    assert re.search(r"<style\b", html, re.IGNORECASE) is None
    assert re.search(r"\sstyle\s*=", html, re.IGNORECASE) is None
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None

    # Every <script> tag must load a local relative src with an empty body.
    scripts = re.findall(
        r"<script\b([^>]*)>(.*?)</script>",
        html,
        re.IGNORECASE | re.DOTALL,
    )
    assert scripts, "expected local script tags in web/index.html"
    for attrs, body in scripts:
        assert body.strip() == "", f"inline script body not allowed: {attrs}"
        src_match = re.search(r'src\s*=\s*"([^"]+)"', attrs)
        assert src_match is not None, f"script missing local src: {attrs}"
        src = src_match.group(1)
        assert not src.startswith(
            ("http://", "https://", "//", "data:", "javascript:")
        )


def test_meta_and_http_csp_headers_are_strict_and_aligned(
    tmp_path: Path,
) -> None:
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    meta_match = re.search(
        r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"',
        html,
        re.IGNORECASE,
    )
    assert meta_match is not None
    meta_csp = meta_match.group(1)
    assert "frame-ancestors" not in meta_csp

    app = create_app(
        database_path=tmp_path / "csp.sqlite3",
        web_dir=WEB_DIR,
        mode="local",
    )
    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        index_resp = client.get("/")
        assert index_resp.status_code == 200
        http_csp = index_resp.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in http_csp

        api_resp = client.get("/api/health")
        assert api_resp.status_code == 200
        api_csp = api_resp.headers["content-security-policy"]
        assert "default-src 'none'" in api_csp
        assert "frame-ancestors 'none'" in api_csp

    for policy in (meta_csp, http_csp):
        for directive in EXPECTED_SHARED_DIRECTIVES:
            assert directive in policy, f"missing {directive!r} in {policy!r}"
        for banned in BANNED_CSP_TOKENS:
            assert banned not in policy.lower(), (
                f"banned token {banned!r} in {policy!r}"
            )
