from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import Asset, Target, User
from app.schemas.schemas import AssetOut, TargetCreate, TargetOut, TargetUpdate

router = APIRouter(prefix="/targets", tags=["Targets"])


@router.get("", response_model=List[TargetOut])
def list_targets(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.query(Target).order_by(desc(Target.created_at)).all()


@router.post("", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
def create_target(
    payload: TargetCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    if payload.authorization_confirmed and not payload.authorization_reference.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Authorization reference / ticket ID is required when confirming authorization.",
        )

    target = Target(
        name=payload.name.strip(),
        target_value=payload.target_value,
        target_type=payload.target_type,
        description=payload.description,
        authorization_confirmed=payload.authorization_confirmed,
        authorization_reference=payload.authorization_reference.strip(),
        authorized_by=payload.authorized_by.strip() or (current_user.full_name if payload.authorization_confirmed else ""),
        scope_rules=payload.scope_rules.model_dump(),
        created_by_id=current_user.id,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    record_audit(
        db,
        action="target.create",
        resource_type="target",
        resource_id=str(target.id),
        user=current_user,
        request=request,
        details={"target_value": target.target_value, "authorized": target.authorization_confirmed},
    )
    return target


@router.get("/{target_id}", response_model=TargetOut)
def get_target(
    target_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    return target


@router.patch("/{target_id}", response_model=TargetOut)
def update_target(
    target_id: int,
    payload: TargetUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    if payload.name is not None:
        target.name = payload.name.strip()
    if payload.description is not None:
        target.description = payload.description
    if payload.authorization_reference is not None:
        target.authorization_reference = payload.authorization_reference.strip()
    if payload.authorized_by is not None:
        target.authorized_by = payload.authorized_by.strip()
    if payload.authorization_confirmed is not None:
        if payload.authorization_confirmed and not (target.authorization_reference or payload.authorization_reference):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Provide an authorization reference before confirming target authorization.",
            )
        target.authorization_confirmed = payload.authorization_confirmed
    if payload.scope_rules is not None:
        target.scope_rules = payload.scope_rules.model_dump()

    db.commit()
    db.refresh(target)
    record_audit(
        db,
        action="target.update",
        resource_type="target",
        resource_id=str(target.id),
        user=current_user,
        request=request,
    )
    return target


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(
    target_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    db.delete(target)
    db.commit()
    record_audit(db, action="target.delete", resource_type="target", resource_id=str(target_id), user=current_user, request=request)


@router.get("/{target_id}/assets", response_model=List[AssetOut])
def get_target_assets(
    target_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.query(Asset).filter(Asset.target_id == target_id).order_by(desc(Asset.last_seen)).all()
