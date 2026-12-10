from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import Asset, User, Vulnerability
from app.schemas.schemas import AssetOut, VulnerabilityOut, VulnerabilityUpdate

router = APIRouter(tags=["Assets & Vulnerabilities"])


@router.get("/assets", response_model=List[AssetOut])
def list_assets(
    target_id: Optional[int] = None,
    asset_type: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(Asset)
    if target_id is not None:
        q = q.filter(Asset.target_id == target_id)
    if asset_type:
        q = q.filter(Asset.asset_type == asset_type)
    if search:
        q = q.filter(Asset.value.ilike(f"%{search.strip()}%"))
    return q.order_by(desc(Asset.risk_score), desc(Asset.last_seen)).limit(300).all()


@router.delete("/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "analyst")),
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    db.delete(asset)
    db.commit()


@router.get("/vulnerabilities", response_model=List[VulnerabilityOut])
def list_vulnerabilities(
    target_id: Optional[int] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = None,
    module: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(Vulnerability)
    if target_id is not None:
        q = q.filter(Vulnerability.target_id == target_id)
    if severity:
        q = q.filter(Vulnerability.severity == severity)
    if status_filter:
        q = q.filter(Vulnerability.status == status_filter)
    if module:
        q = q.filter(Vulnerability.module == module)
    if search:
        q = q.filter(Vulnerability.title.ilike(f"%{search.strip()}%"))
    return q.order_by(desc(Vulnerability.cvss_score), desc(Vulnerability.created_at)).limit(500).all()


@router.patch("/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def update_vulnerability(
    vuln_id: int,
    payload: VulnerabilityUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found")
    if payload.status is not None:
        vuln.status = payload.status
    if payload.analyst_notes is not None:
        vuln.analyst_notes = payload.analyst_notes
    db.commit()
    db.refresh(vuln)
    record_audit(
        db,
        action="vulnerability.triage",
        resource_type="vulnerability",
        resource_id=str(vuln.id),
        user=current_user,
        request=request,
        details={"status": vuln.status},
    )
    return vuln
