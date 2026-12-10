from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.security import get_current_user
from app.models.models import Target, User, Vulnerability
from app.modules.reporting import (
    build_report_payload,
    render_report_html,
    render_report_json,
    render_report_pdf,
)

router = APIRouter(prefix="/reports", tags=["Vulnerability Reports"])


@router.get("/preview/{target_id}")
def preview_report(
    target_id: int,
    include_false_positives: bool = False,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    vulns = db.query(Vulnerability).filter(Vulnerability.target_id == target_id).all()
    return build_report_payload(target, vulns, include_false_positives=include_false_positives)


@router.get("/export/{target_id}")
def export_report(
    target_id: int,
    request: Request,
    fmt: Literal["json", "html", "pdf"] = Query("pdf"),
    include_false_positives: bool = False,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    vulns = db.query(Vulnerability).filter(Vulnerability.target_id == target_id).all()
    payload = build_report_payload(target, vulns, include_false_positives=include_false_positives)

    safe_slug = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in target.name.lower())[:40]
    record_audit(
        db,
        action="report.export",
        resource_type="target",
        resource_id=str(target.id),
        user=current_user,
        request=request,
        details={"format": fmt},
    )

    if fmt == "json":
        content = render_report_json(payload)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="gray_report_{safe_slug}.json"'},
        )
    if fmt == "html":
        content = render_report_html(payload)
        return Response(
            content=content,
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="gray_report_{safe_slug}.html"'},
        )

    pdf_bytes = render_report_pdf(payload)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="gray_report_{safe_slug}.pdf"'},
    )
