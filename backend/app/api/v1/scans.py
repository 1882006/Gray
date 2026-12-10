from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import Scan, ScanLog, ScheduledScan, Target, User
from app.modules.target_utils import verify_target_safety
from app.schemas.schemas import (
    ScanCreate,
    ScanLogOut,
    ScanOut,
    ScheduledScanCreate,
    ScheduledScanOut,
)
from app.worker.orchestrator import dispatch_scan

router = APIRouter(tags=["Scans & Schedules"])


@router.get("/scans", response_model=List[ScanOut])
def list_scans(
    target_id: Optional[int] = None,
    status_filter: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(Scan)
    if target_id is not None:
        q = q.filter(Scan.target_id == target_id)
    if status_filter:
        q = q.filter(Scan.status == status_filter)
    return q.order_by(desc(Scan.created_at)).limit(100).all()


@router.post("/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
def launch_scan(
    payload: ScanCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    if not payload.authorization_attestation:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit authorization attestation is required before launching any assessment.",
        )
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    allowed, reason, _ = verify_target_safety(target)
    if not allowed:
        record_audit(
            db,
            action="scan.blocked",
            resource_type="target",
            resource_id=str(target.id),
            user=current_user,
            status="denied",
            request=request,
            details={"reason": reason},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    scan = Scan(
        target_id=target.id,
        created_by_id=current_user.id,
        scan_type=payload.scan_type,
        profile=payload.profile,
        status="queued",
        progress=0,
        current_stage="Queued for execution",
        summary={"options": payload.options},
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    task_id = dispatch_scan(scan.id)
    if task_id:
        scan.celery_task_id = task_id
        db.commit()
        db.refresh(scan)

    record_audit(
        db,
        action="scan.launch",
        resource_type="scan",
        resource_id=str(scan.id),
        user=current_user,
        request=request,
        details={"target_id": target.id, "scan_type": scan.scan_type, "profile": scan.profile},
    )
    return scan


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


@router.get("/scans/{scan_id}/logs", response_model=List[ScanLogOut])
def get_scan_logs(
    scan_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return db.query(ScanLog).filter(ScanLog.scan_id == scan_id).order_by(ScanLog.id.asc()).all()


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(
    scan_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    if scan.status in ("completed", "failed", "cancelled"):
        return scan
    scan.cancel_requested = True
    if scan.status == "queued":
        scan.status = "cancelled"
        scan.current_stage = "Cancelled"
    else:
        scan.current_stage = "Cancellation requested"
    db.commit()
    db.refresh(scan)
    record_audit(db, action="scan.cancel", resource_type="scan", resource_id=str(scan_id), user=current_user, request=request)
    return scan


@router.get("/schedules", response_model=List[ScheduledScanOut])
def list_schedules(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return db.query(ScheduledScan).order_by(desc(ScheduledScan.created_at)).all()


@router.post("/schedules", response_model=ScheduledScanOut, status_code=status.HTTP_201_CREATED)
def create_schedule(
    payload: ScheduledScanCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    if not target.authorization_confirmed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot schedule scans on an unauthorized target.")
    sched = ScheduledScan(
        name=payload.name,
        target_id=payload.target_id,
        scan_type=payload.scan_type,
        profile=payload.profile,
        cron_expression=payload.cron_expression,
        is_enabled=payload.is_enabled,
        created_by_id=current_user.id,
    )
    db.add(sched)
    db.commit()
    db.refresh(sched)
    record_audit(db, action="schedule.create", resource_type="schedule", resource_id=str(sched.id), user=current_user, request=request)
    return sched


@router.patch("/schedules/{schedule_id}/toggle", response_model=ScheduledScanOut)
def toggle_schedule(
    schedule_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    sched = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not sched:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
    sched.is_enabled = not sched.is_enabled
    db.commit()
    db.refresh(sched)
    return sched


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(
    schedule_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    sched = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not sched:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
    db.delete(sched)
    db.commit()
