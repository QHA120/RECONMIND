from __future__ import annotations

from fastapi import status
from fastapi.responses import JSONResponse


class APIv1Error(Exception):
    """Structured /api/v1 error serialized as {"error": {"code", "message"}}."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        super().__init__(message)

    def to_response(self) -> JSONResponse:
        return JSONResponse(
            status_code=self.status_code,
            content={"error": {"code": self.code, "message": self.message}},
        )


def plan_limit_error(limit_name: str, detail: str) -> APIv1Error:
    """Return HTTP 403 Forbidden when a workspace policy limit is reached."""
    return APIv1Error(
        status.HTTP_403_FORBIDDEN,
        "workspace_limit",
        f"Workspace limit reached ({limit_name}): {detail}",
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
