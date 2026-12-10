from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.models import Asset, Scan, ScanLog, Target, Vulnerability
from app.modules.network_assessment import run_network_assessment
from app.modules.recon import run_reconnaissance
from app.modules.target_utils import verify_target_safety
from app.modules.vuln_scanner import evaluate_vulnerabilities
from app.modules.web_security import run_web_security_assessment


_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="gray-scan")


def _add_log(db: Session, scan_id: int, level: str, module: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
    db.add(
        ScanLog(
            scan_id=scan_id,
            level=level,
            module=module,
            message=message,
            details=details or {},
        )
    )
    db.commit()


def _is_cancelled(db: Session, scan_id: int) -> bool:
    db.expire_all()
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    return bool(scan and scan.cancel_requested)


def _upsert_asset(
    db: Session,
    *,
    target_id: int,
    asset_type: str,
    value: str,
    ip_address: str = "",
    ports: Optional[List[Dict[str, Any]]] = None,
    technologies: Optional[List[str]] = None,
    metadata_json: Optional[Dict[str, Any]] = None,
) -> Asset:
    existing = (
        db.query(Asset)
        .filter(Asset.target_id == target_id, Asset.asset_type == asset_type, Asset.value == value)
        .first()
    )
    now = datetime.now(timezone.utc)
    if existing:
        if ip_address:
            existing.ip_address = ip_address
        if ports is not None:
            existing.ports = ports
        if technologies:
            merged = list(dict.fromkeys((existing.technologies or []) + technologies))
            existing.technologies = merged
        if metadata_json:
            merged_meta = dict(existing.metadata_json or {})
            merged_meta.update(metadata_json)
            existing.metadata_json = merged_meta
        existing.last_seen = now
        db.commit()
        db.refresh(existing)
        return existing

    asset = Asset(
        target_id=target_id,
        asset_type=asset_type,
        value=value,
        ip_address=ip_address,
        ports=ports or [],
        technologies=technologies or [],
        metadata_json=metadata_json or {},
        risk_score=0.0,
        status="active",
        first_seen=now,
        last_seen=now,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def _persist_findings(
    db: Session,
    *,
    scan_id: int,
    target_id: int,
    asset_id: Optional[int],
    findings: List[Dict[str, Any]],
) -> int:
    created = 0
    for f in findings:
        existing = (
            db.query(Vulnerability)
            .filter(
                Vulnerability.target_id == target_id,
                Vulnerability.title == f["title"],
                Vulnerability.status != "remediated",
            )
            .first()
        )
        if existing:
            existing.scan_id = scan_id
            existing.evidence = f.get("evidence", existing.evidence)
            existing.updated_at = datetime.now(timezone.utc)
            continue

        vuln = Vulnerability(
            scan_id=scan_id,
            target_id=target_id,
            asset_id=asset_id,
            title=f["title"],
            module=f.get("module", "vuln"),
            category=f.get("category", "General"),
            owasp_category=f.get("owasp_category", ""),
            severity=f.get("severity", "Info"),
            cvss_score=float(f.get("cvss_score", 0.0)),
            cvss_vector=f.get("cvss_vector", ""),
            cve_id=f.get("cve_id"),
            status="open",
            description=f.get("description", ""),
            evidence=f.get("evidence", ""),
            impact=f.get("impact", ""),
            remediation=f.get("remediation", ""),
            references=f.get("references", []),
        )
        db.add(vuln)
        created += 1
    db.commit()
    return created


def _recalculate_asset_risk(db: Session, target_id: int) -> None:
    weights = {"Critical": 25.0, "High": 12.0, "Medium": 5.0, "Low": 2.0, "Info": 0.0}
    assets = db.query(Asset).filter(Asset.target_id == target_id).all()
    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.target_id == target_id, Vulnerability.status.in_(["open", "confirmed"]))
        .all()
    )
    total_score = min(100.0, sum(weights.get(v.severity, 0.0) for v in vulns))
    for asset in assets:
        if asset.asset_type in ("domain", "web_endpoint", "ip"):
            asset.risk_score = total_score
    db.commit()


def execute_scan(scan_id: int, db_session_factory=SessionLocal) -> None:
    """Execute a full or modular authorized assessment for the given scan ID."""
    db: Session = db_session_factory()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            return
        target = db.query(Target).filter(Target.id == scan.target_id).first()
        if not target:
            scan.status = "failed"
            scan.current_stage = "Target not found"
            db.commit()
            return

        if scan.cancel_requested:
            scan.status = "cancelled"
            scan.current_stage = "Cancelled before start"
            scan.completed_at = datetime.now(timezone.utc)
            db.commit()
            return

        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)
        scan.progress = 5
        scan.current_stage = "Verifying authorization & scope"
        db.commit()

        allowed, reason, resolved_ip = verify_target_safety(target)
        if not allowed:
            _add_log(db, scan_id, "ERROR", "safety_gate", reason)
            scan.status = "failed"
            scan.current_stage = "Blocked by safety gate"
            scan.completed_at = datetime.now(timezone.utc)
            scan.summary = {"error": reason}
            db.commit()
            return

        _add_log(db, scan_id, "INFO", "safety_gate", f"Authorization verified (ref={target.authorization_reference or 'confirmed'}).")
        scope = target.scope_rules or {}
        rate_limit = float(scope.get("rate_limit_rps", get_settings().DEFAULT_RATE_LIMIT_RPS))
        excluded_paths = scope.get("excluded_paths", [])

        def log_cb(level: str, module: str, msg: str) -> None:
            _add_log(db, scan_id, level, module, msg)

        primary_asset: Optional[Asset] = None
        recon_data: Dict[str, Any] = {}
        total_findings = 0
        open_ports: List[Dict[str, Any]] = []
        summary: Dict[str, Any] = {"scan_type": scan.scan_type, "profile": scan.profile}

        # Stage 1: Reconnaissance
        if scan.scan_type in ("recon", "vulnerability", "full"):
            if _is_cancelled(db, scan_id):
                scan.status = "cancelled"
                scan.current_stage = "Cancelled"
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
                return

            scan.progress = 20
            scan.current_stage = "Running reconnaissance & asset discovery"
            db.commit()

            recon_data = run_reconnaissance(
                target.target_value,
                target.target_type,
                profile=scan.profile,
                rate_limit_rps=rate_limit,
                log_cb=log_cb,
            )
            a_records = recon_data.get("dns", {}).get("records", {}).get("A", [])
            ip_val = (a_records[0] if a_records else "") or (resolved_ip or "")
            techs = recon_data.get("http", {}).get("technologies", [])
            primary_asset = _upsert_asset(
                db,
                target_id=target.id,
                asset_type="web_endpoint" if target.target_type == "web_app" else "domain",
                value=recon_data.get("hostname", target.target_value),
                ip_address=ip_val,
                technologies=techs,
                metadata_json={
                    "dns": recon_data.get("dns", {}),
                    "tls": recon_data.get("tls", {}),
                    "http": recon_data.get("http", {}),
                    "rdap": recon_data.get("rdap", {}),
                },
            )
            for sub in recon_data.get("subdomains", {}).get("subdomains", [])[:25]:
                _upsert_asset(
                    db,
                    target_id=target.id,
                    asset_type="subdomain",
                    value=sub,
                    metadata_json={"source": "crt.sh"},
                )
            summary["recon"] = {
                "hostname": recon_data.get("hostname"),
                "technologies": techs,
                "subdomains_found": len(recon_data.get("subdomains", {}).get("subdomains", [])),
            }

        # Stage 2: Vulnerability Assessment
        if scan.scan_type in ("vulnerability", "full"):
            if _is_cancelled(db, scan_id):
                scan.status = "cancelled"
                scan.current_stage = "Cancelled"
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
                return

            scan.progress = 50
            scan.current_stage = "Analyzing configurations & CVE intelligence"
            db.commit()

            vuln_findings = evaluate_vulnerabilities(db, recon_data, log_cb=log_cb)
            total_findings += _persist_findings(
                db,
                scan_id=scan_id,
                target_id=target.id,
                asset_id=primary_asset.id if primary_asset else None,
                findings=vuln_findings,
            )
            summary["vulnerability_checks"] = len(vuln_findings)

        # Stage 3: Web Security Assessment
        if scan.scan_type in ("web_security", "full"):
            if _is_cancelled(db, scan_id):
                scan.status = "cancelled"
                scan.current_stage = "Cancelled"
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
                return

            scan.progress = 72
            scan.current_stage = "Running non-destructive web security posture checks"
            db.commit()

            web_res = run_web_security_assessment(
                target.target_value,
                target.target_type,
                profile=scan.profile,
                rate_limit_rps=rate_limit,
                excluded_paths=excluded_paths,
                log_cb=log_cb,
            )
            if primary_asset is None:
                primary_asset = _upsert_asset(
                    db,
                    target_id=target.id,
                    asset_type="web_endpoint",
                    value=target.target_value,
                    ip_address=resolved_ip or "",
                )
            total_findings += _persist_findings(
                db,
                scan_id=scan_id,
                target_id=target.id,
                asset_id=primary_asset.id,
                findings=web_res.get("findings", []),
            )
            summary["web_security"] = web_res.get("summary", {})

        # Stage 4: Network Security Assessment
        if scan.scan_type in ("network", "full"):
            if _is_cancelled(db, scan_id):
                scan.status = "cancelled"
                scan.current_stage = "Cancelled"
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
                return

            scan.progress = 88
            scan.current_stage = "Inspecting authorized ports & service exposure"
            db.commit()

            net_res = run_network_assessment(
                db,
                target.target_value,
                target.target_type,
                profile=scan.profile,
                rate_limit_rps=rate_limit,
                cancel_check=lambda: _is_cancelled(db, scan_id),
                log_cb=log_cb,
            )
            open_ports = net_res.get("open_ports", [])
            net_asset = _upsert_asset(
                db,
                target_id=target.id,
                asset_type="ip" if net_res.get("ip_address") else "domain",
                value=net_res.get("ip_address") or net_res.get("hostname", target.target_value),
                ip_address=net_res.get("ip_address", ""),
                ports=open_ports,
                metadata_json={"connector": net_res.get("connector", {})},
            )
            total_findings += _persist_findings(
                db,
                scan_id=scan_id,
                target_id=target.id,
                asset_id=net_asset.id,
                findings=net_res.get("findings", []),
            )
            summary["network"] = {
                "ip_address": net_res.get("ip_address"),
                "open_ports": len(open_ports),
            }

        _recalculate_asset_risk(db, target.id)

        db.refresh(scan)
        if scan.cancel_requested:
            scan.status = "cancelled"
            scan.current_stage = "Cancelled"
        else:
            scan.status = "completed"
            scan.progress = 100
            scan.current_stage = "Completed"
        scan.completed_at = datetime.now(timezone.utc)
        summary["new_findings_recorded"] = total_findings
        scan.summary = summary
        db.commit()
        _add_log(db, scan_id, "INFO", "orchestrator", f"Assessment finished with status={scan.status}, new_findings={total_findings}")
    except Exception as exc:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "failed"
            scan.current_stage = f"Failed: {type(exc).__name__}"
            scan.completed_at = datetime.now(timezone.utc)
            scan.summary = {"error": str(exc)}
            db.commit()
            _add_log(db, scan_id, "ERROR", "orchestrator", f"Scan execution failed: {exc}")
    finally:
        db.close()


def dispatch_scan(scan_id: int) -> Optional[str]:
    """Dispatch scan to Celery if enabled, otherwise execute asynchronously in local worker pool."""
    settings = get_settings()
    if settings.USE_CELERY:
        try:
            from app.worker.celery_app import run_scan_celery
            async_result = run_scan_celery.delay(scan_id)
            return async_result.id
        except Exception:
            # Fall back to local thread executor if broker is unreachable
            pass
    _executor.submit(execute_scan, scan_id)
    return None
