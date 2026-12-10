from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import Asset, Target, User, Vulnerability
from app.modules.network_assessment import (
    audit_firewall_rules,
    get_network_connector_status,
    parse_nmap_xml,
)
from app.modules.recon import run_reconnaissance
from app.modules.target_utils import verify_target_safety
from app.modules.web_security import get_dast_connector_status, run_web_security_assessment
from app.schemas.schemas import FirewallAuditRequest, NmapImportRequest

router = APIRouter(tags=["Assessment Modules"])


class QuickTargetRequest(BaseModel):
    target_id: int
    profile: str = "standard_safe"


@router.post("/recon/run")
def run_quick_recon(
    payload: QuickTargetRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    allowed, reason, _ = verify_target_safety(target)
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    res = run_reconnaissance(target.target_value, target.target_type, profile=payload.profile)
    # Persist primary discovered asset
    a_records = res.get("dns", {}).get("records", {}).get("A", [])
    techs = res.get("http", {}).get("technologies", [])
    existing = (
        db.query(Asset)
        .filter(Asset.target_id == target.id, Asset.value == res["hostname"])
        .first()
    )
    if existing:
        existing.ip_address = a_records[0] if a_records else existing.ip_address
        existing.technologies = list(dict.fromkeys((existing.technologies or []) + techs))
        existing.metadata_json = {"dns": res["dns"], "tls": res["tls"], "http": res["http"], "rdap": res["rdap"]}
    else:
        db.add(
            Asset(
                target_id=target.id,
                asset_type="web_endpoint" if target.target_type == "web_app" else "domain",
                value=res["hostname"],
                ip_address=a_records[0] if a_records else "",
                technologies=techs,
                metadata_json={"dns": res["dns"], "tls": res["tls"], "http": res["http"], "rdap": res["rdap"]},
            )
        )
    db.commit()
    record_audit(db, action="recon.run", resource_type="target", resource_id=str(target.id), user=current_user, request=request)
    return {k: v for k, v in res.items() if k != "http_raw"}


@router.get("/web-security/connector")
def web_connector_status(_: User = Depends(get_current_user)):
    return get_dast_connector_status()


@router.post("/web-security/run")
def run_quick_web_assessment(
    payload: QuickTargetRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    allowed, reason, _ = verify_target_safety(target)
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    res = run_web_security_assessment(target.target_value, target.target_type, profile=payload.profile)
    for f in res.get("findings", []):
        exists = (
            db.query(Vulnerability)
            .filter(Vulnerability.target_id == target.id, Vulnerability.title == f["title"], Vulnerability.status != "remediated")
            .first()
        )
        if not exists:
            db.add(
                Vulnerability(
                    target_id=target.id,
                    title=f["title"],
                    module="web",
                    category=f["category"],
                    owasp_category=f["owasp_category"],
                    severity=f["severity"],
                    cvss_score=f["cvss_score"],
                    cvss_vector=f["cvss_vector"],
                    status="open",
                    description=f["description"],
                    evidence=f["evidence"],
                    impact=f["impact"],
                    remediation=f["remediation"],
                    references=f["references"],
                )
            )
    db.commit()
    record_audit(db, action="web_security.run", resource_type="target", resource_id=str(target.id), user=current_user, request=request)
    return res


@router.get("/network/connector")
def network_connector_status(_: User = Depends(get_current_user)):
    return get_network_connector_status()


@router.post("/network/firewall-audit")
def firewall_configuration_audit(
    payload: FirewallAuditRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    result = audit_firewall_rules([r.model_dump() for r in payload.rules])
    if payload.target_id:
        target = db.query(Target).filter(Target.id == payload.target_id).first()
        if target:
            for issue in result["issues"]:
                if issue["severity"] in ("Critical", "High"):
                    exists = (
                        db.query(Vulnerability)
                        .filter(Vulnerability.target_id == target.id, Vulnerability.title == issue["title"])
                        .first()
                    )
                    if not exists:
                        db.add(
                            Vulnerability(
                                target_id=target.id,
                                title=issue["title"],
                                module="network",
                                category="Firewall Configuration",
                                owasp_category="A05:2021 - Security Misconfiguration",
                                severity=issue["severity"],
                                cvss_score=issue["cvss_score"],
                                status="open",
                                description=f"Firewall audit flagged rule {issue['rule_id']}.",
                                evidence=issue["evidence"],
                                impact="Permissive firewall rules expose internal services to untrusted networks.",
                                remediation=issue["remediation"],
                                references=["https://www.cisecurity.org/controls"],
                            )
                        )
            db.commit()
    record_audit(db, action="network.firewall_audit", resource_type="firewall_policy", user=current_user, request=request)
    return result


@router.post("/network/nmap-import")
def import_nmap_xml(
    payload: NmapImportRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    try:
        parsed = parse_nmap_xml(payload.xml_content)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid Nmap XML: {exc}") from exc

    for host in parsed["hosts"]:
        asset = (
            db.query(Asset)
            .filter(Asset.target_id == target.id, Asset.value == host["hostname"])
            .first()
        )
        if asset:
            asset.ports = host["ports"]
            asset.ip_address = host["ip_address"] or asset.ip_address
        else:
            db.add(
                Asset(
                    target_id=target.id,
                    asset_type="ip",
                    value=host["hostname"],
                    ip_address=host["ip_address"],
                    ports=host["ports"],
                    metadata_json={"source": "nmap_xml_import"},
                )
            )
    db.commit()
    record_audit(db, action="network.nmap_import", resource_type="target", resource_id=str(target.id), user=current_user, request=request)
    return parsed
