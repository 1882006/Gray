from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.models import CVEEntry, User
from app.modules.cve_intel import query_nvd_live
from app.schemas.schemas import CVEOut

router = APIRouter(prefix="/cve", tags=["CVE Intelligence"])


@router.get("", response_model=List[CVEOut])
def search_local_cves(
    q: Optional[str] = None,
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(CVEEntry)
    if severity:
        query = query.filter(CVEEntry.severity == severity)
    if q:
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                CVEEntry.cve_id.ilike(term),
                CVEEntry.title.ilike(term),
                CVEEntry.affected_product.ilike(term),
                CVEEntry.description.ilike(term),
            )
        )
    return query.order_by(desc(CVEEntry.cvss_score)).limit(100).all()


@router.get("/nvd-search")
def search_nvd(
    keyword: str = Query(..., min_length=2, max_length=100),
    _: User = Depends(get_current_user),
):
    return query_nvd_live(keyword.strip())
