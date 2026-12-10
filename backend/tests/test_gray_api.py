from unittest.mock import patch
from app.models.models import Vulnerability
from app.modules.vuln_scanner import evaluate_vulnerabilities


def test_health_and_bootstrap_and_rbac(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["service"] == "GRAY"

    # Bootstrap status should initially be false
    bstat = client.get("/api/v1/auth/bootstrap-status")
    assert bstat.status_code == 200
    assert bstat.json()["initialized"] is False

    # Bootstrap admin
    boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "email": "admin@test.local",
            "full_name": "Admin User",
            "password": "StrongPassword123!",
            "role": "admin",
        },
    )
    assert boot.status_code == 201
    admin_token = boot.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Second bootstrap attempt must fail
    boot2 = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "email": "hacker@test.local",
            "full_name": "Unauthorized",
            "password": "StrongPassword123!",
            "role": "admin",
        },
    )
    assert boot2.status_code == 403

    # Create a viewer user as admin
    viewer_create = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "email": "viewer@test.local",
            "full_name": "Viewer User",
            "password": "ViewerPassword123!",
            "role": "viewer",
        },
    )
    assert viewer_create.status_code == 201

    # Login as viewer
    viewer_login = client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@test.local", "password": "ViewerPassword123!"},
    )
    assert viewer_login.status_code == 200
    viewer_headers = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}

    # Viewer cannot list users or create targets
    assert client.get("/api/v1/users", headers=viewer_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/targets",
            headers=viewer_headers,
            json={"name": "Blocked", "target_value": "example.com", "target_type": "domain"},
        ).status_code
        == 403
    )


def test_authorization_gate_and_scan_safety(client):
    login = client.post("/api/v1/auth/login", json={"email": "admin@test.local", "password": "StrongPassword123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Confirming authorization without reference must fail validation
    bad_target = client.post(
        "/api/v1/targets",
        headers=headers,
        json={
            "name": "Missing Ref",
            "target_value": "example.com",
            "target_type": "domain",
            "authorization_confirmed": True,
            "authorization_reference": "",
        },
    )
    assert bad_target.status_code == 422

    # Create unconfirmed target
    unauth_target = client.post(
        "/api/v1/targets",
        headers=headers,
        json={
            "name": "Unconfirmed Target",
            "target_value": "example.com",
            "target_type": "domain",
            "authorization_confirmed": False,
        },
    )
    assert unauth_target.status_code == 201
    unauth_id = unauth_target.json()["id"]

    # Launching scan without attestation must fail
    no_attest = client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "target_id": unauth_id,
            "scan_type": "recon",
            "profile": "passive",
            "authorization_attestation": False,
        },
    )
    assert no_attest.status_code == 403

    # Launching scan on unconfirmed target must fail
    unauth_scan = client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "target_id": unauth_id,
            "scan_type": "recon",
            "profile": "passive",
            "authorization_attestation": True,
        },
    )
    assert unauth_scan.status_code == 403

    # Private/loopback IP target must be blocked when ALLOW_PRIVATE_NETWORK_SCANS=false
    local_target = client.post(
        "/api/v1/targets",
        headers=headers,
        json={
            "name": "Loopback Host",
            "target_value": "127.0.0.1",
            "target_type": "ip_host",
            "authorization_confirmed": True,
            "authorization_reference": "AUTH-TEST-001",
        },
    )
    assert local_target.status_code == 201
    blocked_local = client.post(
        "/api/v1/scans",
        headers=headers,
        json={
            "target_id": local_target.json()["id"],
            "scan_type": "network",
            "profile": "passive",
            "authorization_attestation": True,
        },
    )
    assert blocked_local.status_code == 403


def test_authorized_scan_cancel_and_vuln_triage_and_reports(client, db_session):
    login = client.post("/api/v1/auth/login", json={"email": "admin@test.local", "password": "StrongPassword123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Register authorized external target
    t_res = client.post(
        "/api/v1/targets",
        headers=headers,
        json={
            "name": "Example Corp Staging",
            "target_value": "https://example.com",
            "target_type": "web_app",
            "authorization_confirmed": True,
            "authorization_reference": "PENTEST-2026-042",
            "authorized_by": "CISO Office",
        },
    )
    assert t_res.status_code == 201
    target_id = t_res.json()["id"]

    # Launch scan with mocked dispatch_scan so tests stay deterministic and offline
    with patch("app.api.v1.scans.dispatch_scan", return_value=None):
        s_res = client.post(
            "/api/v1/scans",
            headers=headers,
            json={
                "target_id": target_id,
                "scan_type": "full",
                "profile": "standard_safe",
                "authorization_attestation": True,
            },
        )
    assert s_res.status_code == 201
    scan_id = s_res.json()["id"]

    # Cancel queued scan
    c_res = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=headers)
    assert c_res.status_code == 200
    assert c_res.json()["status"] == "cancelled"

    # Evaluate vulnerability engine directly with synthetic recon telemetry
    recon_sample = {
        "hostname": "example.com",
        "http": {
            "available": True,
            "final_url": "http://example.com/",
            "status_code": 200,
            "headers_lower": {"server": "nginx/1.24.0"},
            "technologies": ["nginx/1.24.0"],
        },
        "tls": {"available": True, "verified": True, "days_remaining": 10, "tls_version": "TLSv1.2"},
        "dns": {"hostname": "example.com", "records": {"MX": ["10 mail.example.com"], "TXT": []}, "spf_present": False, "dmarc_present": False},
    }
    findings = evaluate_vulnerabilities(db_session, recon_sample)
    assert len(findings) >= 6
    assert any(f["cve_id"] for f in findings)

    # Persist a finding and test triage + report exports (JSON, HTML, PDF)
    v = Vulnerability(
        scan_id=scan_id,
        target_id=target_id,
        title=findings[0]["title"],
        module="vuln",
        category=findings[0]["category"],
        owasp_category=findings[0]["owasp_category"],
        severity=findings[0]["severity"],
        cvss_score=findings[0]["cvss_score"],
        cvss_vector=findings[0]["cvss_vector"],
        cve_id=findings[0].get("cve_id"),
        status="open",
        description=findings[0]["description"],
        evidence=findings[0]["evidence"],
        impact=findings[0]["impact"],
        remediation=findings[0]["remediation"],
        references=findings[0]["references"],
    )
    db_session.add(v)
    db_session.commit()
    db_session.refresh(v)

    triage = client.patch(
        f"/api/v1/vulnerabilities/{v.id}",
        headers=headers,
        json={"status": "confirmed", "analyst_notes": "Verified during assessment."},
    )
    assert triage.status_code == 200
    assert triage.json()["status"] == "confirmed"

    # Report preview and exports
    prev = client.get(f"/api/v1/reports/preview/{target_id}", headers=headers)
    assert prev.status_code == 200
    assert prev.json()["total_findings"] == 1

    json_exp = client.get(f"/api/v1/reports/export/{target_id}?fmt=json", headers=headers)
    assert json_exp.status_code == 200
    assert "Example Corp Staging" in json_exp.text

    html_exp = client.get(f"/api/v1/reports/export/{target_id}?fmt=html", headers=headers)
    assert html_exp.status_code == 200
    assert "<html" in html_exp.text.lower()

    pdf_exp = client.get(f"/api/v1/reports/export/{target_id}?fmt=pdf", headers=headers)
    assert pdf_exp.status_code == 200
    assert pdf_exp.content.startswith(b"%PDF-")


def test_firewall_audit_nmap_import_and_cve_catalog(client):
    login = client.post("/api/v1/auth/login", json={"email": "admin@test.local", "password": "StrongPassword123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Firewall audit
    fw_res = client.post(
        "/api/v1/network/firewall-audit",
        headers=headers,
        json={
            "rules": [
                {
                    "rule_id": "FW-01",
                    "direction": "inbound",
                    "action": "allow",
                    "protocol": "tcp",
                    "source": "0.0.0.0/0",
                    "destination_port": "5432",
                    "description": "Exposed Postgres",
                },
                {
                    "rule_id": "FW-02",
                    "direction": "inbound",
                    "action": "allow",
                    "protocol": "tcp",
                    "source": "10.0.0.0/24",
                    "destination_port": "443",
                    "description": "Internal HTTPS",
                },
            ]
        },
    )
    assert fw_res.status_code == 200
    assert fw_res.json()["issues_found"] == 1
    assert fw_res.json()["issues"][0]["severity"] == "High"

    # Nmap XML import + XXE rejection
    targets = client.get("/api/v1/targets", headers=headers).json()
    target_id = targets[0]["id"]

    xxe = client.post(
        "/api/v1/network/nmap-import",
        headers=headers,
        json={
            "target_id": target_id,
            "xml_content": "<!DOCTYPE foo><nmaprun><host></host></nmaprun>",
        },
    )
    assert xxe.status_code == 400

    nmap_xml = """<nmaprun>
      <host>
        <address addr="93.184.216.34" addrtype="ipv4"/>
        <hostnames><hostname name="example.com"/></hostnames>
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https" product="nginx" version="1.25.3"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    imp = client.post(
        "/api/v1/network/nmap-import",
        headers=headers,
        json={"target_id": target_id, "xml_content": nmap_xml},
    )
    assert imp.status_code == 200
    assert imp.json()["host_count"] == 1

    # CVE catalog search & Dashboard overview
    cves = client.get("/api/v1/cve?q=nginx", headers=headers)
    assert cves.status_code == 200
    assert len(cves.json()) >= 1

    dash = client.get("/api/v1/dashboard/overview", headers=headers)
    assert dash.status_code == 200
    assert "kpis" in dash.json()


def test_web_security_posture_and_settings_and_audit(client):
    from unittest.mock import MagicMock
    import httpx
    from app.modules.web_security import run_web_security_assessment

    mock_resp = MagicMock()
    mock_resp.url = "https://example.com/"
    mock_resp.status_code = 200
    hdrs = httpx.Headers(
        [
            ("content-type", "text/html"),
            ("set-cookie", "sessionid=abc123; Path=/"),
            ("access-control-allow-origin", "*"),
            ("access-control-allow-credentials", "true"),
            ("content-security-policy", "default-src 'self' 'unsafe-inline'"),
        ]
    )
    mock_resp.headers = hdrs
    mock_resp.text = '<html><body><form method="post" action="http://example.com/login"><input type="password" name="pw"></form></body></html>'

    mock_client_instance = MagicMock()
    mock_client_instance.__enter__.return_value = mock_client_instance
    mock_client_instance.get.return_value = mock_resp

    with patch("app.modules.web_security.httpx.Client", return_value=mock_client_instance):
        res = run_web_security_assessment("https://example.com", "web_app", profile="passive")

    titles = [f["title"] for f in res["findings"]]
    assert any("Cookie 'sessionid'" in t for t in titles)
    assert any("Insecure CORS Policy" in t for t in titles)
    assert any("Weak Content-Security-Policy" in t for t in titles)
    assert any("Authentication Form Submits Over Plaintext HTTP" in t for t in titles)

    login = client.post("/api/v1/auth/login", json={"email": "admin@test.local", "password": "StrongPassword123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    settings_res = client.get("/api/v1/settings", headers=headers)
    assert settings_res.status_code == 200
    assert "integrations" in settings_res.json()

    audit_res = client.get("/api/v1/audit-logs", headers=headers)
    assert audit_res.status_code == 200
    assert len(audit_res.json()) >= 1

