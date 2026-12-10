from __future__ import annotations

from fastapi import APIRouter

from reconmind.v1.orgs import router as orgs_router
from reconmind.v1.projects import router as projects_router


def create_v1_router() -> APIRouter:
    """Create the versioned /api/v1 router."""
    router = APIRouter(prefix="/api/v1")
    router.include_router(orgs_router)
    router.include_router(projects_router)
    return router
