from collections import defaultdict
from fastapi import APIRouter, Depends
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.models import Asset, AuditLog, Scan, Target, User, Vulnerability

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/overview")
def get_dashboard_overview(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    total_assets = db.query(Asset).count()
    total_targets = db.query(Target).count()
    active_vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.status.notin_(["false_positive", "remediated"]))
        .all()
    )
    total_vulnerabilities = len(active_vulns)
    critical_vulnerabilities = sum(1 for v in active_vulns if v.severity == "Critical")
    high_risk_findings = sum(1 for v in active_vulns if v.severity in ("Critical", "High"))
    completed_assessments = db.query(Scan).filter(Scan.status == "completed").count()

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for v in active_vulns:
        sev_counts[v.severity] = sev_counts.get(v.severity, 0) + 1

    severity_distribution = [
        {"severity": k, "count": sev_counts[k]}
        for k in ("Critical", "High", "Medium", "Low", "Info")
    ]

    # Assessment history grouped by date
    scans = db.query(Scan).order_by(Scan.created_at.asc()).limit(100).all()
    history_map = defaultdict(lambda: {"date": "", "completed": 0, "failed": 0, "total": 0})
    for s in scans:
        day = s.created_at.strftime("%Y-%m-%d")
        history_map[day]["date"] = day
        history_map[day]["total"] += 1
        if s.status == "completed":
            history_map[day]["completed"] += 1
        elif s.status in ("failed", "cancelled"):
            history_map[day]["failed"] += 1
    assessment_history = list(history_map.values())[-14:]

    recent_audits = db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(10).all()
    recent_activity = [
        {
            "id": a.id,
            "action": a.action,
            "actor_email": a.actor_email,
            "resource_type": a.resource_type,
            "resource_id": a.resource_id,
            "status": a.status,
            "created_at": a.created_at.isoformat(),
        }
        for a in recent_audits
    ]

    active_scans = (
        db.query(Scan)
        .filter(Scan.status.in_(["queued", "running"]))
        .order_by(desc(Scan.created_at))
        .limit(5)
        .all()
    )

    return {
        "kpis": {
            "total_targets": total_targets,
            "total_assets": total_assets,
            "total_vulnerabilities": total_vulnerabilities,
            "critical_vulnerabilities": critical_vulnerabilities,
            "high_risk_findings": high_risk_findings,
            "completed_assessments": completed_assessments,
        },
        "severity_distribution": severity_distribution,
        "assessment_history": assessment_history,
        "recent_activity": recent_activity,
        "active_scans": [
            {
                "id": s.id,
                "target_id": s.target_id,
                "scan_type": s.scan_type,
                "status": s.status,
                "progress": s.progress,
                "current_stage": s.current_stage,
            }
            for s in active_scans
        ],
    }
