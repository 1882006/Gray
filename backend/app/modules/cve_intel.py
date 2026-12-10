from typing import Any, Dict, List
import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.models import CVEEntry


SEED_CVES: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2024-6387",
        "title": "OpenSSH regreSSHion Signal Handler Race Condition",
        "description": "A signal handler race condition in OpenSSH server (sshd) on glibc-based Linux systems can allow unauthenticated remote code execution under specific timing conditions.",
        "cvss_score": 8.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "High",
        "published_date": "2024-07-01",
        "affected_product": "openssh",
        "affected_versions": "8.5p1 through 9.7p1",
        "cpe": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        "remediation": "Upgrade OpenSSH to 9.8p1 or later, or apply vendor-backported security patches and restrict SSH exposure via firewall rules.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-6387", "https://www.openssh.com/txt/release-9.8"],
    },
    {
        "cve_id": "CVE-2024-7347",
        "title": "nginx ngx_http_mp4_module Buffer Over-Read",
        "description": "Improper boundary checks in the nginx ngx_http_mp4_module may allow an attacker to cause worker process termination via specially crafted mp4 files.",
        "cvss_score": 5.3,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "severity": "Medium",
        "published_date": "2024-08-14",
        "affected_product": "nginx",
        "affected_versions": "< 1.27.1 / < 1.26.2",
        "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
        "remediation": "Update nginx to 1.27.1, 1.26.2, or later and disable ngx_http_mp4_module if unused.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-7347"],
    },
    {
        "cve_id": "CVE-2023-44487",
        "title": "HTTP/2 Rapid Reset Denial of Service",
        "description": "The HTTP/2 protocol allows stream cancellation bursts (RST_STREAM) that can exhaust server CPU and memory resources across web servers and reverse proxies.",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "severity": "High",
        "published_date": "2023-10-10",
        "affected_product": "nginx",
        "affected_versions": "< 1.25.3",
        "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
        "remediation": "Upgrade web server/proxy to patched versions with HTTP/2 stream rate limits and enforce keepalive_requests thresholds.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-44487"],
    },
    {
        "cve_id": "CVE-2024-38476",
        "title": "Apache HTTP Server mod_proxy Backend Response Smuggling",
        "description": "Vulnerability in Apache HTTP Server 2.4.59 and earlier allows malicious or compromised backend responses to manipulate proxy behavior.",
        "cvss_score": 8.6,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "severity": "High",
        "published_date": "2024-07-01",
        "affected_product": "apache",
        "affected_versions": "<= 2.4.59",
        "cpe": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "remediation": "Upgrade Apache HTTP Server to 2.4.60 or later.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-38476"],
    },
    {
        "cve_id": "CVE-2024-5535",
        "title": "OpenSSL SSL_select_next_proto Out-of-Bounds Read",
        "description": "Calling SSL_select_next_proto with an empty supported client list can result in a memory over-read or crash.",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H",
        "severity": "High",
        "published_date": "2024-06-27",
        "affected_product": "openssl",
        "affected_versions": "3.0.x < 3.0.15, 3.2.x < 3.2.3, 3.3.x < 3.3.2",
        "cpe": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "remediation": "Upgrade OpenSSL to patched branch releases (3.0.15+, 3.2.3+, 3.3.2+).",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-5535"],
    },
    {
        "cve_id": "CVE-2024-10979",
        "title": "PostgreSQL PL/Perl Environment Variable Manipulation",
        "description": "Incorrect control of environment variables in PostgreSQL PL/Perl allows an unprivileged database user to modify process environment variables.",
        "cvss_score": 8.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "severity": "High",
        "published_date": "2024-11-14",
        "affected_product": "postgresql",
        "affected_versions": "< 17.1, < 16.5, < 15.9",
        "cpe": "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
        "remediation": "Update PostgreSQL to 17.1, 16.5, 15.9, or newer and restrict database network access.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-10979"],
    },
    {
        "cve_id": "CVE-2024-31449",
        "title": "Redis Lua Library Stack Overflow",
        "description": "Authenticated users executing specially crafted Lua commands in Redis can trigger a stack buffer overflow in the bit library.",
        "cvss_score": 7.0,
        "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "severity": "High",
        "published_date": "2024-10-02",
        "affected_product": "redis",
        "affected_versions": "< 7.4.1, < 7.2.6",
        "cpe": "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*",
        "remediation": "Upgrade Redis to 7.4.1 / 7.2.6+, bind Redis to internal interfaces only, and enforce ACLs.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-31449"],
    },
    {
        "cve_id": "CVE-2024-2961",
        "title": "GNU C Library iconv Buffer Overflow in PHP Targets",
        "description": "Out-of-bounds write in glibc iconv() ISO-2022-CN-EXT conversion can impact PHP applications processing untrusted character encodings.",
        "cvss_score": 8.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "severity": "High",
        "published_date": "2024-04-17",
        "affected_product": "php",
        "affected_versions": "glibc <= 2.39",
        "cpe": "cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*",
        "remediation": "Patch OS glibc packages immediately and sanitize character encoding inputs.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-2961"],
    },
    {
        "cve_id": "CVE-2020-11023",
        "title": "jQuery Cross-Site Scripting in htmlPrefilter",
        "description": "Passing HTML containing <option> elements from untrusted sources to jQuery DOM manipulation methods may execute untrusted JavaScript.",
        "cvss_score": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "severity": "Medium",
        "published_date": "2020-04-29",
        "affected_product": "jquery",
        "affected_versions": ">= 1.0.3, < 3.5.0",
        "cpe": "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*",
        "remediation": "Upgrade jQuery to 3.5.0 or newer and enforce strict Content-Security-Policy.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-11023"],
    },
    {
        "cve_id": "CVE-2024-34351",
        "title": "Next.js Server Actions Server-Side Request Forgery",
        "description": "Improper Host header validation in Next.js Server Actions redirects can enable SSRF when handling relative redirects.",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "severity": "High",
        "published_date": "2024-05-15",
        "affected_product": "next.js",
        "affected_versions": ">= 13.4.0, < 14.1.1",
        "cpe": "cpe:2.3:a:vercel:next.js:*:*:*:*:*:*:*:*",
        "remediation": "Upgrade Next.js to 14.1.1 or later and validate Host/Origin headers at the reverse proxy.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-34351"],
    },
    {
        "cve_id": "CVE-2024-45337",
        "title": "golang.org/x/crypto/ssh Authorization Bypass",
        "description": "Applications using PublicKeyCallback in golang.org/x/crypto/ssh could misuse key verification state across multiple attempted keys.",
        "cvss_score": 9.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "severity": "Critical",
        "published_date": "2024-12-11",
        "affected_product": "ssh",
        "affected_versions": "golang.org/x/crypto < 0.31.0",
        "cpe": "cpe:2.3:a:golang:crypto:*:*:*:*:*:*:*:*",
        "remediation": "Update golang.org/x/crypto to v0.31.0+ and audit SSH callback implementations.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-45337"],
    },
]


def seed_cve_catalog(db: Session) -> None:
    """Ensure local CVE catalog contains baseline entries without duplicates."""
    existing = {row[0] for row in db.query(CVEEntry.cve_id).all()}
    added = 0
    for item in SEED_CVES:
        if item["cve_id"] not in existing:
            db.add(CVEEntry(**item, source="local_catalog"))
            added += 1
    if added:
        db.commit()


def match_technologies_to_cves(db: Session, detected_items: List[str]) -> List[CVEEntry]:
    """Match detected technology/banner strings against known CVE catalog entries."""
    if not detected_items:
        return []
    normalized = " ".join(detected_items).lower()
    all_cves = db.query(CVEEntry).all()
    matches: List[CVEEntry] = []
    for cve in all_cves:
        prod = (cve.affected_product or "").lower()
        if prod and prod in normalized:
            matches.append(cve)
    return matches


def query_nvd_live(keyword: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Query NIST NVD API v2.0 for live CVE intelligence."""
    settings = get_settings()
    headers = {"Accept": "application/json"}
    if settings.NVD_API_KEY:
        headers["apiKey"] = settings.NVD_API_KEY

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {"keywordSearch": keyword, "resultsPerPage": 10}
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(url, params=params, headers=headers)
            if resp.status_code != 200:
                return {
                    "available": False,
                    "source": "nvd_api_v2",
                    "results": [],
                    "error": f"NVD API returned HTTP {resp.status_code}",
                }
            payload = resp.json()
            results = []
            for item in payload.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                descs = cve.get("descriptions", [])
                desc_en = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                metrics = cve.get("metrics", {})
                cvss_score = 0.0
                cvss_vector = ""
                severity = "Info"
                for key in ("cvssMetricV31", "cvssMetricV30"):
                    arr = metrics.get(key, [])
                    if arr:
                        cdata = arr[0].get("cvssData", {})
                        cvss_score = float(cdata.get("baseScore", 0.0))
                        cvss_vector = cdata.get("vectorString", "")
                        severity = str(cdata.get("baseSeverity", "INFO")).capitalize()
                        break
                refs = [r.get("url", "") for r in cve.get("references", [])[:5] if r.get("url")]
                results.append(
                    {
                        "cve_id": cve_id,
                        "title": f"{cve_id} ({keyword})",
                        "description": desc_en[:600],
                        "cvss_score": cvss_score,
                        "cvss_vector": cvss_vector,
                        "severity": severity,
                        "published_date": (cve.get("published") or "")[:10],
                        "affected_product": keyword,
                        "affected_versions": "See NVD CPE configurations",
                        "cpe": "",
                        "remediation": "Review vendor advisory and apply recommended security updates.",
                        "references": refs,
                        "source": "nvd_api",
                    }
                )
            return {
                "available": True,
                "source": "nvd_api_v2",
                "total_results": payload.get("totalResults", len(results)),
                "results": results,
            }
    except Exception as exc:
        return {
            "available": False,
            "source": "nvd_api_v2",
            "results": [],
            "error": f"NVD API unreachable: {type(exc).__name__}",
        }
