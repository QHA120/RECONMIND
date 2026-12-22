from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_cloud_auth_lifecycle_sync_hooks_present():
    ws_js = (ROOT / "web" / "workspace-v1.js").read_text(encoding="utf-8")
    dash_js = (ROOT / "web" / "dashboard.js").read_text(encoding="utf-8")
    hud_js = (ROOT / "web" / "cyber-hud.js").read_text(encoding="utf-8")

    # workspace-v1 exposes auth sync bridge and resets state cleanly on logout
    assert "window.__v1SyncAuthState" in ws_js
    assert "resetCloudWorkspaceState" in ws_js
    assert "normalizeCloudView" in ws_js
    assert "Promise.allSettled" in ws_js

    # dashboard.js notifies workspace-v1 on login, active session check, and logout
    assert dash_js.count("window.__v1SyncAuthState") >= 3
    assert 'if (viewName === "services") viewName = "hosts";' in dash_js
    assert 'if (viewName === "evidence") viewName = "surface";' in dash_js

    # cyber-hud.js gates local-only navigation commands when v1-cloud-active is active
    assert 'document.body.classList.contains("v1-cloud-active")' in hud_js
