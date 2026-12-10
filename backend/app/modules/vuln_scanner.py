from typing import Any, Callable, Dict, List, Optional
from sqlalchemy.orm import Session

from app.modules.cve_intel import match_technologies_to_cves


def _finding(
    *,
    title: str,
    category: str,
    owasp_category: str,
    severity: str,
    cvss_score: float,
    cvss_vector: str,
    description: str,
    evidence: str,
    impact: str,
    remediation: str,
    references: List[str],
    cve_id: Optional[str] = None,
    module: str = "vuln",
) -> Dict[str, Any]:
    return {
        "title": title,
        "module": module,
        "category": category,
        "owasp_category": owasp_category,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cve_id": cve_id,
        "description": description,
        "evidence": evidence,
        "impact": impact,
        "remediation": remediation,
        "references": references,
    }


def evaluate_vulnerabilities(
    db: Session,
    recon_data: Dict[str, Any],
    *,
    log_cb: Optional[Callable[[str, str, str], None]] = None,
) -> List[Dict[str, Any]]:
    """
    Analyze reconnaissance telemetry for security misconfigurations, TLS weaknesses,
    missing security headers, email spoofing gaps, and known CVEs on detected stack.
    """
    findings: List[Dict[str, Any]] = []
    http_info = recon_data.get("http", {})
    headers_lower = http_info.get("headers_lower", {})
    tls_info = recon_data.get("tls", {})
    dns_info = recon_data.get("dns", {})

    if log_cb:
        log_cb("INFO", "vuln", "Evaluating HTTP security headers and server exposure")

    if http_info.get("available"):
        final_url = http_info.get("final_url", "")
        if final_url.startswith("http://"):
            findings.append(
                _finding(
                    title="Unencrypted HTTP Transport in Use",
                    category="Transport Security",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    severity="High",
                    cvss_score=7.4,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    description="The web application responded over plaintext HTTP without redirecting to HTTPS.",
                    evidence=f"Final URL: {final_url} (HTTP {http_info.get('status_code')})",
                    impact="Network observers can intercept or tamper with traffic, session tokens, and credentials in transit.",
                    remediation="Enforce HTTPS across all endpoints with 301 permanent redirects and enable HSTS.",
                    references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                )
            )

        required_headers = [
            (
                "strict-transport-security",
                "Missing HTTP Strict-Transport-Security (HSTS) Header",
                "Medium",
                5.3,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "A05:2021 - Security Misconfiguration",
                "Enforce Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            ),
            (
                "content-security-policy",
                "Missing Content-Security-Policy (CSP) Header",
                "Medium",
                5.4,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "A05:2021 - Security Misconfiguration",
                "Define a strict Content-Security-Policy restricting script-src, object-src, and frame-ancestors.",
            ),
            (
                "x-frame-options",
                "Missing X-Frame-Options Clickjacking Protection",
                "Low",
                3.1,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
                "A05:2021 - Security Misconfiguration",
                "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.",
            ),
            (
                "x-content-type-options",
                "Missing X-Content-Type-Options Header",
                "Low",
                3.1,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
                "A05:2021 - Security Misconfiguration",
                "Set X-Content-Type-Options: nosniff on all HTTP responses.",
            ),
            (
                "referrer-policy",
                "Missing Referrer-Policy Header",
                "Info",
                0.0,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                "A05:2021 - Security Misconfiguration",
                "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            ),
            (
                "permissions-policy",
                "Missing Permissions-Policy Header",
                "Info",
                0.0,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                "A05:2021 - Security Misconfiguration",
                "Restrict unused browser features using Permissions-Policy.",
            ),
        ]

        for hdr, title, sev, cvss, vec, owasp, rem in required_headers:
            if hdr not in headers_lower:
                findings.append(
                    _finding(
                        title=title,
                        category="Security Headers",
                        owasp_category=owasp,
                        severity=sev,
                        cvss_score=cvss,
                        cvss_vector=vec,
                        description=f"The HTTP response from {final_url} omits the `{hdr}` security header.",
                        evidence=f"Header `{hdr}` not present in response headers: {list(headers_lower.keys())[:15]}",
                        impact="Lack of defense-in-depth browser security controls increases exposure to client-side attacks.",
                        remediation=rem,
                        references=["https://owasp.org/www-project-secure-headers/"],
                    )
                )

        server_banner = headers_lower.get("server", "")
        powered_by = headers_lower.get("x-powered-by", "")
        if server_banner or powered_by:
            findings.append(
                _finding(
                    title="Server / Framework Version Banner Disclosure",
                    category="Information Disclosure",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    severity="Low",
                    cvss_score=3.7,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    description="HTTP response headers expose software stack or server version details.",
                    evidence=f"Server: '{server_banner}' | X-Powered-By: '{powered_by}'",
                    impact="Attackers can correlate exposed versions against known CVE databases for targeted reconnaissance.",
                    remediation="Suppress or minimize Server and X-Powered-By response headers at the reverse proxy/web server.",
                    references=["https://owasp.org/www-project-web-security-testing-guide/"],
                )
            )

    # TLS Checks
    if log_cb:
        log_cb("INFO", "vuln", "Assessing TLS configuration and certificate validity")
    if tls_info.get("available"):
        if not tls_info.get("verified", True):
            findings.append(
                _finding(
                    title="TLS Certificate Validation Failure",
                    category="TLS Configuration",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    severity="High",
                    cvss_score=7.4,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    description="The target's TLS certificate failed standard chain or hostname verification.",
                    evidence=tls_info.get("error", "Certificate verification failed"),
                    impact="Clients cannot verify server authenticity, exposing connections to MitM interception.",
                    remediation="Install a valid certificate signed by a trusted CA matching the target SANs.",
                    references=["https://ssl-config.mozilla.org/"],
                )
            )
        days_rem = tls_info.get("days_remaining")
        if days_rem is not None and days_rem < 30:
            sev = "High" if days_rem <= 0 else "Medium"
            score = 7.5 if days_rem <= 0 else 4.8
            findings.append(
                _finding(
                    title="TLS Certificate Expired or Expiring Soon",
                    category="TLS Configuration",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    severity=sev,
                    cvss_score=score,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
                    description=f"The TLS certificate has {days_rem} days remaining before expiration.",
                    evidence=f"notAfter: {tls_info.get('not_after')} (days_remaining={days_rem})",
                    impact="Expired certificates trigger browser security errors and disrupt trusted encrypted communications.",
                    remediation="Renew the TLS certificate and automate rotation via ACME/certbot.",
                    references=["https://ssl-config.mozilla.org/"],
                )
            )
        tls_ver = tls_info.get("tls_version", "")
        if tls_ver in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(
                _finding(
                    title=f"Deprecated TLS Protocol Negotiated ({tls_ver})",
                    category="TLS Configuration",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    severity="High",
                    cvss_score=7.4,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    description=f"The server negotiated legacy protocol {tls_ver}, which has known cryptographic weaknesses.",
                    evidence=f"Negotiated protocol: {tls_ver}, cipher: {tls_info.get('cipher_suite')}",
                    impact="Weakened transport confidentiality and compliance violations (PCI-DSS, NIST).",
                    remediation="Disable TLS 1.0 and 1.1; allow only TLS 1.2 and TLS 1.3 with AEAD ciphers.",
                    references=["https://datatracker.ietf.org/doc/rfc8996/"],
                )
            )

    # DNS Email Authentication Posture
    if dns_info and dns_info.get("records", {}).get("MX"):
        if not dns_info.get("spf_present"):
            findings.append(
                _finding(
                    title="Missing SPF DNS Record for Mail Domain",
                    category="DNS Security",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    severity="Medium",
                    cvss_score=5.3,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                    description="Domain publishes MX records without an SPF TXT policy.",
                    evidence=f"MX={dns_info['records'].get('MX')} | TXT={dns_info['records'].get('TXT')}",
                    impact="Increases susceptibility to domain email spoofing and phishing.",
                    remediation="Publish a restrictive SPF TXT record ending with `-all` or `~all`.",
                    references=["https://dmarc.org/overview/"],
                )
            )
        if not dns_info.get("dmarc_present"):
            findings.append(
                _finding(
                    title="Missing DMARC Policy Record",
                    category="DNS Security",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    severity="Low",
                    cvss_score=3.7,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
                    description="No `_dmarc` TXT record was found for this domain.",
                    evidence=f"_dmarc.{dns_info.get('hostname')} TXT query returned no records.",
                    impact="Receiving mail servers lack policy guidance for spoofed messages.",
                    remediation="Publish a DMARC record (`v=DMARC1; p=quarantine; ...`) and monitor aggregate reports.",
                    references=["https://dmarc.org/overview/"],
                )
            )

    # CVE Matching on Detected Technologies
    detected_tech = http_info.get("technologies", [])
    if detected_tech:
        if log_cb:
            log_cb("INFO", "vuln", f"Matching detected stack against CVE catalog: {detected_tech}")
        matched_cves = match_technologies_to_cves(db, detected_tech)
        for cve in matched_cves:
            findings.append(
                _finding(
                    title=f"Potential Known Vulnerability in {cve.affected_product}: {cve.cve_id}",
                    category="Known CVE / Outdated Software",
                    owasp_category="A06:2021 - Vulnerable and Outdated Components",
                    severity=cve.severity,
                    cvss_score=cve.cvss_score,
                    cvss_vector=cve.cvss_vector,
                    cve_id=cve.cve_id,
                    description=f"{cve.title}. {cve.description} (Affected versions: {cve.affected_versions}; verify exact installed patch level).",
                    evidence=f"Detected technology indicators: {detected_tech}",
                    impact="If running an unpatched version within the affected range, the system may be exposed to this CVE.",
                    remediation=cve.remediation,
                    references=cve.references or [],
                )
            )

    if log_cb:
        log_cb("INFO", "vuln", f"Vulnerability assessment completed with {len(findings)} findings")
    return findings
