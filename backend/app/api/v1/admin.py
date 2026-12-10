from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import get_current_user, hash_password, require_roles
from app.models.models import AuditLog, PlatformSetting, User
from app.modules.network_assessment import get_network_connector_status
from app.modules.web_security import get_dast_connector_status
from app.schemas.schemas import (
    AuditLogOut,
    SafetySettingsUpdate,
    UserCreate,
    UserOut,
    UserUpdate,
)

router = APIRouter(tags=["Administration & Settings"])


@router.get("/users", response_model=List[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin")),
):
    return db.query(User).order_by(User.id.asc()).all()


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered")
    user = User(
        email=payload.email,
        full_name=payload.full_name,
        role=payload.role,
        hashed_password=hash_password(payload.password),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit(db, action="user.create", resource_type="user", resource_id=str(user.id), user=current_user, request=request, details={"role": user.role})
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.role is not None:
        if user.id == current_user.id and payload.role != "admin":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot demote your own admin account")
        user.role = payload.role
    if payload.is_active is not None:
        if user.id == current_user.id and not payload.is_active:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot deactivate your own account")
        user.is_active = payload.is_active
    if payload.password is not None:
        user.hashed_password = hash_password(payload.password)
    db.commit()
    db.refresh(user)
    record_audit(db, action="user.update", resource_type="user", resource_id=str(user.id), user=current_user, request=request)
    return user


@router.get("/audit-logs", response_model=List[AuditLogOut])
def get_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    return db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(min(limit, 500)).all()


@router.get("/settings")
def get_platform_settings(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    settings = get_settings()
    stored = db.query(PlatformSetting).filter(PlatformSetting.key == "safety_defaults").first()
    safety_defaults = (
        stored.value
        if stored
        else {
            "default_rate_limit_rps": settings.DEFAULT_RATE_LIMIT_RPS,
            "default_request_timeout_sec": settings.DEFAULT_REQUEST_TIMEOUT_SEC,
            "allow_private_network_scans": settings.ALLOW_PRIVATE_NETWORK_SCANS,
            "require_authorization_reference": True,
            "max_scan_concurrency": settings.MAX_SCAN_CONCURRENCY,
        }
    )

    db_backend = "PostgreSQL" if settings.DATABASE_URL.startswith("postgresql") else "SQLite (Local Mode)"
    return {
        "safety_defaults": safety_defaults,
        "environment": {
            "app_name": settings.APP_NAME,
            "tagline": settings.APP_TAGLINE,
            "version": settings.APP_VERSION,
            "app_env": settings.APP_ENV,
            "database_backend": db_backend,
            "worker_mode": "Celery + Redis" if settings.USE_CELERY else "In-Process Async Worker",
        },
        "integrations": [
            {
                "name": "NIST NVD API v2.0",
                "configured": True,
                "status": "API Key Configured" if settings.NVD_API_KEY else "Public Rate-Limited Mode (No API Key)",
                "notes": "Set NVD_API_KEY in .env for higher rate limits.",
            },
            get_dast_connector_status(),
            get_network_connector_status(),
        ],
    }


@router.put("/settings/safety")
def update_safety_settings(
    payload: SafetySettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    stored = db.query(PlatformSetting).filter(PlatformSetting.key == "safety_defaults").first()
    data = payload.model_dump()
    if stored:
        stored.value = data
        stored.updated_by_id = current_user.id
    else:
        stored = PlatformSetting(key="safety_defaults", value=data, updated_by_id=current_user.id)
        db.add(stored)
    db.commit()
    record_audit(db, action="settings.update", resource_type="platform_settings", resource_id="safety_defaults", user=current_user, request=request)
    return {"safety_defaults": data}
