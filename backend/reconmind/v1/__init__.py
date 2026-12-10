from __future__ import annotations

from fastapi import APIRouter

from reconmind.v1.assets import router as assets_router
from reconmind.v1.findings import router as findings_router
from reconmind.v1.orgs import router as orgs_router
from reconmind.v1.projects import router as projects_router
from reconmind.v1.scans import router as scans_router


def create_v1_router() -> APIRouter:
    """Create the versioned /api/v1 router."""
    router = APIRouter(prefix="/api/v1")
    router.include_router(orgs_router)
    router.include_router(projects_router)
    router.include_router(scans_router)
    router.include_router(assets_router)
    router.include_router(findings_router)
    return router
