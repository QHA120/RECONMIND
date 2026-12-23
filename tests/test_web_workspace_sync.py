from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_local_workspace_sync_hooks_and_no_dead_auth_ui():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    ws_js = (ROOT / "web" / "workspace-v1.js").read_text(encoding="utf-8")
    dash_js = (ROOT / "web" / "dashboard.js").read_text(encoding="utf-8")
    hud_js = (ROOT / "web" / "cyber-hud.js").read_text(encoding="utf-8")

    # workspace-v1 keeps view normalization and parallel loading
    assert "normalizeCloudView" in ws_js
    assert "Promise.allSettled" in ws_js

    # dead cloud auth UI and lifecycle hooks are removed in local-only mode
    assert 'id="auth-screen"' not in html
    assert 'id="cloud-logout"' not in html
    assert "window.__v1SyncAuthState" not in dash_js
    assert 'if (viewName === "services") viewName = "hosts";' in dash_js
    assert 'if (viewName === "evidence") viewName = "surface";' in dash_js

    # cyber-hud.js gates local-only navigation commands when v1-cloud-active is active
    assert 'document.body.classList.contains("v1-cloud-active")' in hud_js
