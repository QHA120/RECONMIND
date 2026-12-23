from __future__ import annotations

import ast
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from reconmind.api import create_app
from reconmind.enrichment.feeds import ThreatIntelFeedClient
from reconmind.reporting.generator import _sanitize_accent_color, generate_security_report
from reconmind.sqlite_data_client import SQLiteDataClient


@pytest.mark.parametrize(
    ("raw_color", "expected"),
    [
        ("#0284c7", "#0284c7"),
        ("#abc", "#abc"),
        (" #A1B2C3 ", "#A1B2C3"),
        (
            "#0284c7; } body { background: url(https://evil.example/p.png) } .x { color: #000",
            "#0284c7",
        ),
        ("red; background:url(javascript:alert(1))", "#0284c7"),
        ("#fff\n;color:red", "#0284c7"),
        ("#12345", "#0284c7"),
        ("#1234567", "#0284c7"),
        ("#ggg", "#0284c7"),
        ("", "#0284c7"),
        (None, "#0284c7"),
    ],
)
def test_sanitize_accent_color_allows_only_hex(raw_color: object, expected: str) -> None:
    assert _sanitize_accent_color(raw_color) == expected


def test_html_report_blocks_css_injection_in_accent_color() -> None:
    payload = "#0284c7; } body { background: url(https://evil.example/x.png) } .x { color: #000"
    rendered = generate_security_report(
        org={
            "id": "00000000-0000-4000-8000-000000000002",
            "name": "Acme Sec",
            "branding": {"accent_color": payload},
        },
        project=None,
        assets=[],
        findings=[],
        report_type="executive",
        output_format="html",
        use_branding=True,
    )
    html_out = rendered["content"]
    assert "border-bottom: 3px solid #0284c7;" in html_out
    assert "color: #0284c7;" in html_out
    assert "evil.example" not in html_out
    assert "url(" not in html_out


def test_enrichment_env_defaults_to_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RECONMIND_ENRICHMENT_ENABLED", raising=False)
    assert ThreatIntelFeedClient().enabled is False


@pytest.mark.parametrize(
    "raw_value",
    ["", "   ", "0", "false", "False", "no", "off", "maybe", "tru", "enabled", "2"],
)
def test_enrichment_env_rejects_non_opt_in_values(
    monkeypatch: pytest.MonkeyPatch,
    raw_value: str,
) -> None:
    monkeypatch.setenv("RECONMIND_ENRICHMENT_ENABLED", raw_value)
    assert ThreatIntelFeedClient().enabled is False


@pytest.mark.parametrize("raw_value", ["1", "true", "TRUE", " True ", "yes", "on"])
def test_enrichment_env_accepts_explicit_opt_in_values(
    monkeypatch: pytest.MonkeyPatch,
    raw_value: str,
) -> None:
    monkeypatch.setenv("RECONMIND_ENRICHMENT_ENABLED", raw_value)
    assert ThreatIntelFeedClient().enabled is True


@pytest.mark.parametrize("flag", [True, False])
def test_enrichment_explicit_constructor_overrides_env(
    monkeypatch: pytest.MonkeyPatch,
    flag: bool,
) -> None:
    monkeypatch.setenv("RECONMIND_ENRICHMENT_ENABLED", "false" if flag else "true")
    assert ThreatIntelFeedClient(enabled=flag).enabled is flag


@pytest.mark.parametrize(
    ("stored_type", "expected_slug"),
    [
        ("executive", "executive"),
        ("technical", "technical"),
        ('executive"; filename="evil.html', "report"),
        ("../admin\r\nX-Injected: 1", "report"),
        ("", "report"),
    ],
)
def test_download_report_allowlists_report_type(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stored_type: str,
    expected_slug: str,
) -> None:
    app = create_app(database_path=tmp_path / "reconmind.sqlite3")
    runtime = app.state.local_runtime
    runtime.data_client.ensure_default_org_id()
    orig_org_request = runtime.data_client.org_request
    fake_id = "11111111-1111-4111-8111-111111111111"

    def patched_org_request(method: str, table: str, **kwargs):
        if method == "GET" and table == "reports":
            return [
                {
                    "id": fake_id,
                    "report_type": stored_type,
                    "format": "markdown",
                    "content": "# Report",
                }
            ]
        return orig_org_request(method, table, **kwargs)

    monkeypatch.setattr(runtime.data_client, "org_request", patched_org_request)
    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        resp = client.get(f"/api/v1/reports/{fake_id}/download")
    assert resp.status_code == 200
    assert (
        resp.headers["content-disposition"]
        == f'attachment; filename="reconmind-{expected_slug}-{fake_id[:8]}.md"'
    )


@pytest.mark.parametrize("method", ["POST", "PATCH"])
def test_sqlite_data_client_rejects_none_body(tmp_path: Path, method: str) -> None:
    client = SQLiteDataClient(tmp_path / "client.sqlite3")
    with pytest.raises(ValueError, match="non-empty JSON object"):
        client.org_request(method, "projects", access_token="local-session", body=None)


def test_patched_modules_contain_no_assert_statements() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    for rel in (
        "backend/reconmind/importers/pipeline.py",
        "backend/reconmind/sqlite_data_client.py",
    ):
        tree = ast.parse((repo_root / rel).read_text(encoding="utf-8"))
        asserts = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        assert asserts == [], f"Unexpected assert statements in {rel}: {asserts}"
