from __future__ import annotations

import json

from reconmind.core.errors import APIv1Error, plan_limit_error


def test_workspace_limit_error_has_no_billing_upgrade_url() -> None:
    err = plan_limit_error("ai_calls_per_month", "Monthly limit reached.")
    assert err.status_code == 403
    assert err.code == "workspace_limit"
    assert "/settings/billing" not in err.message
    assert "upgrade" not in err.message.lower()

    resp = err.to_response()
    assert resp.status_code == 403
    payload = json.loads(resp.body.decode("utf-8"))
    assert payload == {
        "error": {
            "code": "workspace_limit",
            "message": "Workspace limit reached (ai_calls_per_month): Monthly limit reached.",
        }
    }
    assert "upgrade_url" not in payload["error"]


def test_apiv1_error_envelope_omits_upgrade_url() -> None:
    resp = APIv1Error(400, "bad_request", "Invalid parameter.").to_response()
    assert resp.status_code == 400
    assert json.loads(resp.body.decode("utf-8")) == {
        "error": {"code": "bad_request", "message": "Invalid parameter."}
    }
