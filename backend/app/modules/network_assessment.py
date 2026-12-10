import shutil
import socket
from typing import Any, Callable, Dict, List, Optional
import xml.etree.ElementTree as ET

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.modules.cve_intel import match_technologies_to_cves
from app.modules.target_utils import RateLimiter, normalize_target


STANDARD_PORTS: Dict[int, Dict[str, Any]] = {
    21: {"service": "FTP", "risk": "High", "cvss": 7.5, "reason": "Unencrypted file transfer protocol exposed publicly."},
    22: {"service": "SSH", "risk": "Info", "cvss": 0.0, "reason": "Remote administration port exposed; ensure key-only auth & source IP restrictions."},
    23: {"service": "Telnet", "risk": "Critical", "cvss": 9.1, "reason": "Legacy plaintext remote shell protocol exposed."},
    25: {"service": "SMTP", "risk": "Info", "cvss": 0.0, "reason": "Mail transfer port reachable."},
    53: {"service": "DNS", "risk": "Info", "cvss": 0.0, "reason": "DNS service port reachable."},
    80: {"service": "HTTP", "risk": "Info", "cvss": 0.0, "reason": "Web service port reachable."},
    110: {"service": "POP3", "risk": "Medium", "cvss": 5.3, "reason": "Unencrypted mail retrieval port reachable."},
    143: {"service": "IMAP", "risk": "Medium", "cvss": 5.3, "reason": "Unencrypted IMAP port reachable."},
    443: {"service": "HTTPS", "risk": "Info", "cvss": 0.0, "reason": "Encrypted web service port reachable."},
    445: {"service": "SMB", "risk": "High", "cvss": 8.1, "reason": "Windows SMB file-sharing port exposed; should not face untrusted networks."},
    3306: {"service": "MySQL", "risk": "High", "cvss": 7.5, "reason": "Database service port exposed to network."},
    3389: {"service": "RDP", "risk": "High", "cvss": 7.5, "reason": "Remote Desktop Protocol exposed; restrict behind VPN/bastion."},
    5432: {"service": "PostgreSQL", "risk": "High", "cvss": 7.5, "reason": "PostgreSQL database port exposed to network."},
    6379: {"service": "Redis", "risk": "Critical", "cvss": 9.1, "reason": "Redis in-memory store port exposed; restrict to internal subnet and enforce ACLs."},
    8080: {"service": "HTTP-Alt", "risk": "Low", "cvss": 3.7, "reason": "Alternate HTTP service port open."},
    8443: {"service": "HTTPS-Alt", "risk": "Info", "cvss": 0.0, "reason": "Alternate HTTPS service port open."},
}

SENSITIVE_MANAGEMENT_PORTS = {"21", "22", "23", "445", "1433", "3306", "3389", "5432", "6379", "27017", "any", "*"}


def get_network_connector_status() -> Dict[str, Any]:
    """Report actual availability of local Nmap binary or external network scanner."""
    settings = get_settings()
    configured_path = settings.NMAP_BINARY_PATH.strip()
    detected_bin = configured_path or shutil.which("nmap")
    available = bool(detected_bin)
    return {
        "name": "Nmap / External Network Scanner Connector",
        "configured": available,
        "status": f"Available ({detected_bin})" if available else "Not Installed (Built-in Safe TCP Inspector & Nmap XML Import Active)",
        "binary_path": detected_bin,
        "notes": (
            "Nmap binary detected."
            if available
            else "Nmap CLI is not installed in this environment. GRAY uses its built-in rate-limited TCP connect/banner inspector and supports Nmap XML result imports."
        ),
    }


def _grab_banner(sock: socket.socket, port: int) -> str:
    try:
        sock.settimeout(1.5)
        if port in (80, 8080):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        data = sock.recv(256)
        return data.decode("utf-8", errors="ignore").strip().splitlines()[0][:140] if data else ""
    except Exception:
        return ""


def run_network_assessment(
    db: Session,
    target_value: str,
    target_type: str,
    *,
    profile: str = "standard_safe",
    rate_limit_rps: float = 5.0,
    cancel_check: Optional[Callable[[], bool]] = None,
    log_cb: Optional[Callable[[str, str, str], None]] = None,
) -> Dict[str, Any]:
    """
    Authorized, rate-limited TCP connect & service inventory assessment.
    """
    hostname, _, _ = normalize_target(target_value, target_type)
    limiter = RateLimiter(rate_limit_rps)
    ports_to_check = [80, 443, 22, 8080, 8443] if profile == "passive" else list(STANDARD_PORTS.keys())

    open_ports: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    resolved_ip = ""

    try:
        resolved_ip = socket.gethostbyname(hostname)
    except OSError as exc:
        if log_cb:
            log_cb("WARN", "network", f"DNS resolution failed for {hostname}: {exc}")
        return {
            "hostname": hostname,
            "ip_address": "",
            "open_ports": [],
            "findings": [],
            "connector": get_network_connector_status(),
            "error": f"Could not resolve host {hostname}",
        }

    if log_cb:
        log_cb("INFO", "network", f"Checking {len(ports_to_check)} service ports on {hostname} ({resolved_ip}) with rate limit {rate_limit_rps} rps")

    banners_collected: List[str] = []

    for port in ports_to_check:
        if cancel_check and cancel_check():
            if log_cb:
                log_cb("WARN", "network", "Network assessment cancelled by operator")
            break
        limiter.wait()
        meta = STANDARD_PORTS.get(port, {"service": "unknown", "risk": "Info", "cvss": 0.0, "reason": "Port reachable"})
        try:
            with socket.create_connection((resolved_ip, port), timeout=1.5) as sock:
                banner = _grab_banner(sock, port)
                if banner:
                    banners_collected.append(banner)
                port_entry = {
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": meta["service"],
                    "banner": banner,
                }
                open_ports.append(port_entry)

                if meta["risk"] in ("Critical", "High", "Medium", "Low"):
                    findings.append(
                        {
                            "title": f"Exposed Network Service: {meta['service']} (TCP/{port})",
                            "module": "network",
                            "category": "Port Exposure",
                            "owasp_category": "A05:2021 - Security Misconfiguration",
                            "severity": meta["risk"],
                            "cvss_score": meta["cvss"],
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            "cve_id": None,
                            "description": f"{meta['reason']} Service banner: {banner or 'None returned'}.",
                            "evidence": f"TCP connect succeeded on {resolved_ip}:{port} ({meta['service']})",
                            "impact": "Exposing administrative, database, or unencrypted services increases external attack surface.",
                            "remediation": f"Restrict TCP/{port} via firewall ACLs/security groups to trusted internal networks or VPNs, and disable unused services.",
                            "references": ["https://www.cisecurity.org/controls"],
                        }
                    )
        except OSError:
            continue

    # Match collected banners against CVE catalog
    if banners_collected:
        matched_cves = match_technologies_to_cves(db, banners_collected)
        for cve in matched_cves:
            findings.append(
                {
                    "title": f"Service Banner Matches Known CVE Product ({cve.affected_product}): {cve.cve_id}",
                    "module": "network",
                    "category": "Service Version Risk",
                    "owasp_category": "A06:2021 - Vulnerable and Outdated Components",
                    "severity": cve.severity,
                    "cvss_score": cve.cvss_score,
                    "cvss_vector": cve.cvss_vector,
                    "cve_id": cve.cve_id,
                    "description": f"{cve.title}. {cve.description}",
                    "evidence": f"Observed service banners: {banners_collected}",
                    "impact": "Outdated network service software may be vulnerable to known exploits.",
                    "remediation": cve.remediation,
                    "references": cve.references or [],
                }
            )

    if log_cb:
        log_cb("INFO", "network", f"Network assessment complete: {len(open_ports)} open ports, {len(findings)} findings")

    return {
        "hostname": hostname,
        "ip_address": resolved_ip,
        "open_ports": open_ports,
        "findings": findings,
        "connector": get_network_connector_status(),
    }


def audit_firewall_rules(rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Audit firewall rule definitions for permissive exposure and configuration risks."""
    issues: List[Dict[str, Any]] = []
    passed = 0

    for rule in rules:
        rid = rule.get("rule_id", "unknown")
        direction = (rule.get("direction") or "inbound").lower()
        action = (rule.get("action") or "allow").lower()
        protocol = (rule.get("protocol") or "tcp").lower()
        source = (rule.get("source") or "").strip()
        dest_port = str(rule.get("destination_port") or "").strip().lower()

        if action != "allow" or direction != "inbound":
            passed += 1
            continue

        is_any_source = source in ("0.0.0.0/0", "::/0", "*", "any")
        if is_any_source and (protocol == "any" or dest_port in ("*", "any", "0-65535", "1-65535")):
            issues.append(
                {
                    "rule_id": rid,
                    "severity": "Critical",
                    "cvss_score": 9.3,
                    "title": f"Unrestricted Inbound 'Allow Any' Firewall Rule ({rid})",
                    "evidence": f"direction={direction}, action={action}, proto={protocol}, source={source}, port={dest_port}",
                    "remediation": "Replace broad allow-any rules with least-privilege CIDR ranges and explicit service ports.",
                }
            )
        elif is_any_source and any(p in dest_port.split(",") for p in SENSITIVE_MANAGEMENT_PORTS):
            issues.append(
                {
                    "rule_id": rid,
                    "severity": "High",
                    "cvss_score": 7.8,
                    "title": f"Sensitive Port Exposed to Internet (0.0.0.0/0) in Rule {rid}",
                    "evidence": f"source={source}, destination_port={dest_port}, protocol={protocol}",
                    "remediation": "Restrict management and database ports to bastion/VPN CIDR blocks.",
                }
            )
        elif is_any_source:
            issues.append(
                {
                    "rule_id": rid,
                    "severity": "Info",
                    "cvss_score": 0.0,
                    "title": f"Publicly Accessible Service Rule ({rid})",
                    "evidence": f"source={source}, destination_port={dest_port}",
                    "remediation": "Verify that port exposure is intentional and fronted by WAF/DDoS protection.",
                }
            )
        else:
            passed += 1

    return {
        "total_rules": len(rules),
        "compliant_rules": passed,
        "issues_found": len(issues),
        "issues": issues,
    }


def parse_nmap_xml(xml_content: str) -> Dict[str, Any]:
    """Safely parse Nmap XML output into host, port, and service inventory records."""
    if "<!DOCTYPE" in xml_content.upper() or "<!ENTITY" in xml_content.upper():
        raise ValueError("XML DOCTYPE/ENTITY declarations are rejected for security.")

    root = ET.fromstring(xml_content)
    hosts: List[Dict[str, Any]] = []
    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        ip_addr = addr_el.get("addr", "") if addr_el is not None else ""
        hostnames = [hn.get("name", "") for hn in host_el.findall("./hostnames/hostname") if hn.get("name")]
        ports: List[Dict[str, Any]] = []
        for port_el in host_el.findall("./ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            svc_el = port_el.find("service")
            ports.append(
                {
                    "port": int(port_el.get("portid", "0")),
                    "protocol": port_el.get("protocol", "tcp"),
                    "state": "open",
                    "service": svc_el.get("name", "unknown") if svc_el is not None else "unknown",
                    "product": svc_el.get("product", "") if svc_el is not None else "",
                    "version": svc_el.get("version", "") if svc_el is not None else "",
                }
            )
        if ip_addr or hostnames:
            hosts.append(
                {
                    "ip_address": ip_addr,
                    "hostname": hostnames[0] if hostnames else ip_addr,
                    "ports": ports,
                }
            )
    return {"hosts": hosts, "host_count": len(hosts)}
