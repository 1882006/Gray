from typing import Any, Dict, Optional
from fastapi import Request
from sqlalchemy.orm import Session
from app.models.models import AuditLog, User


def record_audit(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: str = "",
    user: Optional[User] = None,
    actor_email: Optional[str] = None,
    status: str = "success",
    request: Optional[Request] = None,
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    ip_address = ""
    if request is not None and request.client is not None:
        ip_address = request.client.host or ""
    entry = AuditLog(
        user_id=user.id if user else None,
        actor_email=actor_email or (user.email if user else "system"),
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        status=status,
        ip_address=ip_address,
        details=details or {},
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
