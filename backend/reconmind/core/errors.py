from __future__ import annotations

from fastapi import status
from fastapi.responses import JSONResponse


class APIv1Error(Exception):
    """Structured /api/v1 error serialized as {"error": {"code", "message"}}."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        upgrade_url: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.upgrade_url = upgrade_url
        super().__init__(message)

    def to_response(self) -> JSONResponse:
        error_body: dict[str, str] = {
            "code": self.code,
            "message": self.message,
        }
        if self.upgrade_url:
            error_body["upgrade_url"] = self.upgrade_url
        return JSONResponse(
            status_code=self.status_code,
            content={"error": error_body},
        )


def plan_limit_error(limit_name: str, detail: str) -> APIv1Error:
    """Return HTTP 402 Payment Required with limit details and upgrade path."""
    return APIv1Error(
        status.HTTP_402_PAYMENT_REQUIRED,
        "plan_limit",
        f"Plan limit reached ({limit_name}): {detail} Upgrade at /settings/billing.",
        upgrade_url="/settings/billing",
    )


class DataAPIUnavailable(Exception):
    """The local data store could not be reached or returned unusable data."""


class DataAPIError(Exception):
    """The local data store rejected a request."""

    def __init__(self, status_code: int, code: str | None = None) -> None:
        self.status_code = status_code
        self.code = code
        safe_code = code if code else "unknown"
        super().__init__(
            f"Data store rejected the request (HTTP {status_code}, code {safe_code})."
        )
