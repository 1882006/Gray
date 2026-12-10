import re
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin
from bs4 import BeautifulSoup
import httpx

from app.core.config import get_settings
from app.modules.target_utils import RateLimiter, normalize_target


SAFE_POSTURE_PATHS = [
    ("/robots.txt", "Robots Exclusion Policy"),
    ("/.well-known/security.txt", "Security Contact Policy"),
    ("/.git/HEAD", "Exposed Git Repository Metadata"),
    ("/.env", "Exposed Environment Configuration File"),
]

ERROR_SIGNATURES = [
    ("SQL Syntax / Database Error Disclosure", re.compile(r"(sql syntax|mysql_fetch|pg_query|ora-\d{5}|sqlite3\.operationalerror)", re.I)),
    ("Application Stack Trace Disclosure", re.compile(r"(traceback \(most recent call last\)|fatal error:|uncaught exception|stack trace:)", re.I)),
]


def get_dast_connector_status() -> Dict[str, Any]:
    """Clearly reports external DAST integration status without faking tool availability."""
    settings = get_settings()
    configured = bool(settings.ZAP_API_URL)
    return {
        "name": "OWASP ZAP / External DAST Adapter",
        "configured": configured,
        "status": "Connected" if configured else "Not Configured (Integration Interface Ready)",
        "endpoint": settings.ZAP_API_URL if configured else None,
        "notes": (
            "External DAST endpoint configured via ZAP_API_URL."
            if configured
            else "GRAY's built-in non-destructive web posture engine runs natively. Set ZAP_API_URL and ZAP_API_KEY in .env to bridge an external ZAP instance."
        ),
    }


def _web_finding(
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
) -> Dict[str, Any]:
    return {
        "title": title,
        "module": "web",
        "category": category,
        "owasp_category": owasp_category,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cve_id": None,
        "description": description,
        "evidence": evidence,
        "impact": impact,
        "remediation": remediation,
        "references": references,
    }


def run_web_security_assessment(
    target_value: str,
    target_type: str,
    *,
    profile: str = "standard_safe",
    rate_limit_rps: float = 5.0,
    excluded_paths: Optional[List[str]] = None,
    log_cb: Optional[Callable[[str, str, str], None]] = None,
) -> Dict[str, Any]:
    """
    Non-destructive web security posture assessment:
    - Cookie & session management flags
    - CORS & CSRF configuration checks
    - Authentication form transport & hygiene
    - Directory listing & sensitive path exposure checks
    - Passive error disclosure & CSP XSS-surface assessment
    Does NOT send exploit payloads or perform brute-forcing.
    """
    settings = get_settings()
    limiter = RateLimiter(rate_limit_rps)
    _, base_url, _ = normalize_target(target_value, target_type)
    excluded = set(excluded_paths or [])
    findings: List[Dict[str, Any]] = []
    checks_summary: Dict[str, Any] = {
        "target_url": base_url,
        "cookies_inspected": 0,
        "forms_inspected": 0,
        "paths_checked": [],
        "dast_connector": get_dast_connector_status(),
    }

    if log_cb:
        log_cb("INFO", "web", f"Starting non-destructive web security assessment for {base_url}")

    try:
        limiter.wait()
        with httpx.Client(
            timeout=settings.DEFAULT_REQUEST_TIMEOUT_SEC,
            follow_redirects=True,
            headers={"User-Agent": settings.SCANNER_USER_AGENT},
        ) as client:
            resp = client.get(base_url)
            final_url = str(resp.url)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            checks_summary["final_url"] = final_url
            checks_summary["status_code"] = resp.status_code

            # 1. Cookie & Session Management Hygiene
            raw_set_cookies = resp.headers.get_list("set-cookie")
            checks_summary["cookies_inspected"] = len(raw_set_cookies)
            for raw_cookie in raw_set_cookies:
                cookie_name = raw_cookie.split("=", 1)[0].strip()
                low = raw_cookie.lower()
                missing_flags = []
                if "httponly" not in low:
                    missing_flags.append("HttpOnly")
                if final_url.startswith("https://") and "secure" not in low:
                    missing_flags.append("Secure")
                if "samesite" not in low:
                    missing_flags.append("SameSite")
                if missing_flags:
                    findings.append(
                        _web_finding(
                            title=f"Cookie '{cookie_name}' Missing Security Attributes ({', '.join(missing_flags)})",
                            category="Session Management",
                            owasp_category="A07:2021 - Identification and Authentication Failures",
                            severity="Medium" if "HttpOnly" in missing_flags or "Secure" in missing_flags else "Low",
                            cvss_score=5.4 if "HttpOnly" in missing_flags else 3.5,
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                            description=f"The Set-Cookie header for '{cookie_name}' lacks recommended security flags: {', '.join(missing_flags)}.",
                            evidence=f"Set-Cookie: {raw_cookie[:180]}",
                            impact="Cookies without HttpOnly/Secure/SameSite are more exposed to script access, plaintext interception, or CSRF.",
                            remediation="Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all session and sensitive cookies.",
                            references=["https://owasp.org/www-community/controls/SecureCookieAttribute"],
                        )
                    )

            # 2. CORS Configuration Analysis
            acao = headers_lower.get("access-control-allow-origin", "")
            acac = headers_lower.get("access-control-allow-credentials", "").lower()
            if acao == "*" and acac == "true":
                findings.append(
                    _web_finding(
                        title="Insecure CORS Policy: Wildcard Origin with Credentials",
                        category="CORS Misconfiguration",
                        owasp_category="A01:2021 - Broken Access Control",
                        severity="High",
                        cvss_score=7.5,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                        description="Access-Control-Allow-Origin is wildcarded alongside Access-Control-Allow-Credentials: true.",
                        evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                        impact="Cross-origin requests from untrusted origins may read authenticated responses if origin reflection is paired.",
                        remediation="Specify an explicit allowlist of trusted origins and avoid wildcarding credentialed endpoints.",
                        references=["https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"],
                    )
                )
            elif acao == "*":
                findings.append(
                    _web_finding(
                        title="Permissive Wildcard CORS Header (Access-Control-Allow-Origin: *)",
                        category="CORS Misconfiguration",
                        owasp_category="A01:2021 - Broken Access Control",
                        severity="Info",
                        cvss_score=0.0,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                        description="Endpoint allows cross-origin reads from any origin without credentials.",
                        evidence="Access-Control-Allow-Origin: *",
                        impact="Ensure no private or tenant-specific data is served from endpoints with wildcard CORS.",
                        remediation="Restrict Access-Control-Allow-Origin to explicit trusted domains for non-public APIs.",
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
                    )
                )

            # 3. CSP & XSS Surface Posture
            csp = headers_lower.get("content-security-policy", "")
            if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
                findings.append(
                    _web_finding(
                        title="Weak Content-Security-Policy Allows unsafe-inline or unsafe-eval",
                        category="XSS Defense Posture",
                        owasp_category="A03:2021 - Injection",
                        severity="Medium",
                        cvss_score=4.7,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
                        description="The active Content-Security-Policy permits 'unsafe-inline' or 'unsafe-eval', weakening XSS mitigation.",
                        evidence=f"Content-Security-Policy: {csp[:240]}",
                        impact="Inline scripts or dynamic evaluation could execute if an injection flaw exists in application markup.",
                        remediation="Replace 'unsafe-inline' and 'unsafe-eval' with cryptographic nonces or hashes.",
                        references=["https://owasp.org/www-community/controls/Content_Security_Policy"],
                    )
                )

            # 4. HTML Forms: CSRF Token & Authentication Transport Checks
            if "text/html" in headers_lower.get("content-type", ""):
                soup = BeautifulSoup(resp.text[:200_000], "html.parser")
                forms = soup.find_all("form")
                checks_summary["forms_inspected"] = len(forms)

                for idx, form in enumerate(forms[:20], start=1):
                    method = (form.get("method") or "get").lower()
                    action = form.get("action") or ""
                    has_password = form.find("input", attrs={"type": lambda t: t and t.lower() == "password"}) is not None
                    if has_password and action.lower().startswith("http://"):
                        findings.append(
                            _web_finding(
                                title="Authentication Form Submits Over Plaintext HTTP",
                                category="Authentication Security",
                                owasp_category="A07:2021 - Identification and Authentication Failures",
                                severity="High",
                                cvss_score=7.4,
                                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                description=f"Form #{idx} contains a password input whose action targets unencrypted HTTP.",
                                evidence=f"<form action='{action}' method='{method}'>",
                                impact="Submitted credentials can be intercepted over the network.",
                                remediation="Ensure all authentication form actions and endpoints strictly use HTTPS.",
                                references=["https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"],
                            )
                        )

                    if method == "post":
                        hidden_inputs = form.find_all("input", attrs={"type": lambda t: t and t.lower() == "hidden"})
                        csrf_found = any(
                            any(tok in (inp.get("name") or "").lower() for tok in ("csrf", "xsrf", "_token", "authenticity_token", "nonce"))
                            for inp in hidden_inputs
                        )
                        if not csrf_found:
                            findings.append(
                                _web_finding(
                                    title=f"POST Form #{idx} Lacks Visible Anti-CSRF Token Field",
                                    category="CSRF Configuration",
                                    owasp_category="A01:2021 - Broken Access Control",
                                    severity="Low",
                                    cvss_score=4.3,
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
                                    description="An HTML POST form did not contain a recognizable hidden CSRF token field (note: SPA header tokens or SameSite cookies may provide mitigation).",
                                    evidence=f"<form action='{action or '/'}' method='post'>",
                                    impact="State-changing forms without CSRF tokens or strict SameSite cookies may allow forged cross-site requests.",
                                    remediation="Include per-session/per-request CSRF synchronizer tokens or custom request headers validated server-side.",
                                    references=["https://owasp.org/www-community/attacks/csrf"],
                                )
                            )

                # Directory listing check on root
                body_low = resp.text[:40_000].lower()
                if "<title>index of /" in body_low or "directory listing for /" in body_low:
                    findings.append(
                        _web_finding(
                            title="Web Server Directory Listing Enabled",
                            category="Directory Listing",
                            owasp_category="A05:2021 - Security Misconfiguration",
                            severity="Medium",
                            cvss_score=5.3,
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                            description="The web server returned an auto-generated directory index page.",
                            evidence=f"Directory index signature detected at {final_url}",
                            impact="Exposes file names, backups, or internal application structure.",
                            remediation="Disable directory auto-indexing (`Options -Indexes` in Apache or `autoindex off` in nginx).",
                            references=["https://owasp.org/www-project-web-security-testing-guide/"],
                        )
                    )

                # Passive Error / Stack Trace Disclosure
                for err_title, pattern in ERROR_SIGNATURES:
                    match = pattern.search(resp.text[:50_000])
                    if match:
                        findings.append(
                            _web_finding(
                                title=err_title,
                                category="Sensitive Information Exposure",
                                owasp_category="A05:2021 - Security Misconfiguration",
                                severity="Medium",
                                cvss_score=5.3,
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                                description="Application response contains detailed database or stack trace error signatures.",
                                evidence=f"Matched signature: '{match.group(0)}'",
                                impact="Reveals internal schema, query structure, or server file paths.",
                                remediation="Disable debug error output in production and return generic error pages.",
                                references=["https://owasp.org/www-project-web-security-testing-guide/"],
                            )
                        )

            # 5. Sensitive Path & Security Metadata Checks (safe single GETs, non-destructive)
            if profile in ("standard_safe", "deep_audit"):
                for path, label in SAFE_POSTURE_PATHS:
                    if path in excluded:
                        continue
                    limiter.wait()
                    probe_url = urljoin(final_url, path)
                    try:
                        p_resp = client.get(probe_url)
                        checks_summary["paths_checked"].append({"path": path, "status": p_resp.status_code})
                        if path == "/.git/HEAD" and p_resp.status_code == 200 and "ref:" in p_resp.text[:100]:
                            findings.append(
                                _web_finding(
                                    title="Exposed .git Repository Metadata (/.git/HEAD)",
                                    category="Sensitive Information Exposure",
                                    owasp_category="A05:2021 - Security Misconfiguration",
                                    severity="High",
                                    cvss_score=7.5,
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    description="The .git/HEAD file is publicly accessible via HTTP.",
                                    evidence=f"GET {probe_url} -> 200 OK ({p_resp.text[:60].strip()})",
                                    impact="Public exposure of .git metadata can allow reconstruction of application source code and configuration.",
                                    remediation="Block public web access to `/.git` and hidden dotfiles at the web server.",
                                    references=["https://owasp.org/www-project-web-security-testing-guide/"],
                                )
                            )
                        elif path == "/.env" and p_resp.status_code == 200 and "=" in p_resp.text[:400] and "<html" not in p_resp.text[:200].lower():
                            findings.append(
                                _web_finding(
                                    title="Exposed Environment File (/.env)",
                                    category="Sensitive Information Exposure",
                                    owasp_category="A05:2021 - Security Misconfiguration",
                                    severity="Critical",
                                    cvss_score=9.1,
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                    description="An environment configuration file appears publicly readable over HTTP.",
                                    evidence=f"GET {probe_url} -> 200 OK (key=value structure detected; contents redacted for safety)",
                                    impact="May expose application secrets, database URIs, and API credentials.",
                                    remediation="Immediately remove `.env` from web roots, deny dotfile access, and rotate any exposed secrets.",
                                    references=["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
                                )
                            )
                    except Exception:
                        checks_summary["paths_checked"].append({"path": path, "status": "unreachable"})

            if log_cb:
                log_cb("INFO", "web", f"Web posture assessment complete: {len(findings)} findings")

    except Exception as exc:
        if log_cb:
            log_cb("WARN", "web", f"Web target unreachable for live HTTP checks: {type(exc).__name__}")
        checks_summary["error"] = f"{type(exc).__name__}: {exc}"

    return {
        "summary": checks_summary,
        "findings": findings,
    }
