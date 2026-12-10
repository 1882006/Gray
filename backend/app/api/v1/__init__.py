from fastapi import APIRouter
from app.api.v1 import admin, assessments, auth, cve, dashboard, reports, scans, targets, vulnerabilities

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(dashboard.router)
api_router.include_router(targets.router)
api_router.include_router(scans.router)
api_router.include_router(assessments.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(cve.router)
api_router.include_router(reports.router)
api_router.include_router(admin.router)
