from datetime import datetime, timezone
import socket
import ssl
from typing import Any, Callable, Dict, List, Optional
from bs4 import BeautifulSoup
import dns.resolver
import httpx

from app.core.config import get_settings
from app.modules.target_utils import RateLimiter, normalize_target


def lookup_dns_records(hostname: str) -> Dict[str, Any]:
    """Perform safe DNS record lookup across common record types."""
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    records: Dict[str, List[str]] = {}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 5.0

    for rtype in record_types:
        try:
            answers = resolver.resolve(hostname, rtype)
            records[rtype] = [rdata.to_text().strip('"') for rdata in answers]
        except Exception:
            records[rtype] = []

    # Check DMARC record on _dmarc.<hostname>
    dmarc_records: List[str] = []
    try:
        answers = resolver.resolve(f"_dmarc.{hostname}", "TXT")
        dmarc_records = [rdata.to_text().strip('"') for rdata in answers]
    except Exception:
        pass

    spf_records = [txt for txt in records.get("TXT", []) if txt.lower().startswith("v=spf1")]
    return {
        "hostname": hostname,
        "records": records,
        "spf_present": len(spf_records) > 0,
        "spf_records": spf_records,
        "dmarc_present": len(dmarc_records) > 0,
        "dmarc_records": dmarc_records,
    }


def lookup_rdap_whois(domain: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Query public RDAP directory for registration/WHOIS metadata."""
    parts = domain.split(".")
    registrable = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    url = f"https://rdap.org/domain/{registrable}"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(url, headers={"Accept": "application/rdap+json"})
            if resp.status_code != 200:
                return {
                    "available": False,
                    "source": "rdap.org",
                    "domain": registrable,
                    "error": f"RDAP returned HTTP {resp.status_code}",
                }
            data = resp.json()
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
            nameservers = [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]
            entities = []
            for ent in data.get("entities", []):
                roles = ent.get("roles", [])
                handle = ent.get("handle", "")
                entities.append({"handle": handle, "roles": roles})
            return {
                "available": True,
                "source": "rdap.org",
                "domain": data.get("ldhName", registrable),
                "status": data.get("status", []),
                "events": events,
                "nameservers": nameservers,
                "entities": entities[:8],
            }
    except Exception as exc:
        return {
            "available": False,
            "source": "rdap.org",
            "domain": registrable,
            "error": f"RDAP lookup unavailable: {type(exc).__name__}",
        }


def inspect_tls_certificate(hostname: str, port: int = 443, timeout: float = 6.0) -> Dict[str, Any]:
    """Perform a standard TLS handshake to inspect certificate and protocol details."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                tls_version = ssock.version()
                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]
                not_before = cert.get("notBefore", "")
                not_after = cert.get("notAfter", "")
                days_remaining: Optional[int] = None
                if not_after:
                    try:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_remaining = (exp_dt - datetime.now(timezone.utc)).days
                    except ValueError:
                        pass
                return {
                    "available": True,
                    "hostname": hostname,
                    "port": port,
                    "tls_version": tls_version,
                    "cipher_suite": cipher[0] if cipher else "",
                    "cipher_bits": cipher[2] if cipher else 0,
                    "subject_cn": subject.get("commonName", ""),
                    "issuer_org": issuer.get("organizationName", issuer.get("commonName", "")),
                    "sans": sans[:25],
                    "not_before": not_before,
                    "not_after": not_after,
                    "days_remaining": days_remaining,
                    "verified": True,
                }
    except ssl.SSLCertVerificationError as exc:
        return {
            "available": True,
            "hostname": hostname,
            "port": port,
            "verified": False,
            "error": f"Certificate verification failed: {exc.verify_message}",
        }
    except Exception as exc:
        return {
            "available": False,
            "hostname": hostname,
            "port": port,
            "verified": False,
            "error": f"TLS handshake unavailable: {type(exc).__name__}",
        }


def inspect_http_and_tech(base_url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Fetch HTTP headers and passively fingerprint web technologies."""
    settings = get_settings()
    urls_to_try = [base_url]
    if not base_url.startswith("http"):
        urls_to_try = [f"https://{base_url}", f"http://{base_url}"]

    last_error = ""
    for url in urls_to_try:
        try:
            with httpx.Client(
                timeout=timeout,
                follow_redirects=True,
                headers={"User-Agent": settings.SCANNER_USER_AGENT},
            ) as client:
                resp = client.get(url)
                headers_lower = {k.lower(): v for k, v in resp.headers.items()}
                technologies: List[str] = []

                server_hdr = headers_lower.get("server", "")
                powered_by = headers_lower.get("x-powered-by", "")
                if server_hdr:
                    technologies.append(server_hdr)
                if powered_by:
                    technologies.append(powered_by)

                # Passive HTML inspection
                title = ""
                if "text/html" in headers_lower.get("content-type", ""):
                    soup = BeautifulSoup(resp.text[:150_000], "html.parser")
                    if soup.title and soup.title.string:
                        title = soup.title.string.strip()[:160]
                    gen = soup.find("meta", attrs={"name": lambda x: x and x.lower() == "generator"})
                    if gen and gen.get("content"):
                        technologies.append(gen["content"].strip())
                    html_lower = resp.text[:100_000].lower()
                    signatures = {
                        "React": ["__react", "data-reactroot", "react-dom"],
                        "Next.js": ["__next_data__", "/_next/static"],
                        "Vue.js": ["__vue__", "data-v-"],
                        "Angular": ["ng-version", "ng-app"],
                        "WordPress": ["wp-content", "wp-includes"],
                        "jQuery": ["jquery"],
                        "Bootstrap": ["bootstrap"],
                        "Cloudflare": ["cf-ray"],
                    }
                    for tech_name, markers in signatures.items():
                        if any(m in html_lower or m in headers_lower for m in markers):
                            technologies.append(tech_name)

                # Cookie tech clues
                set_cookie = headers_lower.get("set-cookie", "").lower()
                if "phpsessid" in set_cookie:
                    technologies.append("PHP")
                if "jsessionid" in set_cookie:
                    technologies.append("Java / Servlet")
                if "asp.net" in set_cookie:
                    technologies.append("ASP.NET")

                # Deduplicate preserving order
                dedup_tech = list(dict.fromkeys([t for t in technologies if t]))

                return {
                    "available": True,
                    "final_url": str(resp.url),
                    "status_code": resp.status_code,
                    "title": title,
                    "headers": dict(resp.headers),
                    "headers_lower": headers_lower,
                    "cookies": list(resp.cookies.keys()),
                    "technologies": dedup_tech,
                    "redirect_chain": [str(r.url) for r in resp.history],
                    "body_snippet": resp.text[:4000] if "text/html" in headers_lower.get("content-type", "") else "",
                }
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            continue

    return {
        "available": False,
        "error": last_error or "HTTP endpoint unreachable",
        "headers": {},
        "headers_lower": {},
        "technologies": [],
    }


def discover_subdomains_ct(domain: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Passive subdomain discovery via Certificate Transparency logs (crt.sh)."""
    parts = domain.split(".")
    root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    url = f"https://crt.sh/?q=%.{root_domain}&output=json"
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(url, headers={"Accept": "application/json"})
            if resp.status_code != 200:
                return {
                    "available": False,
                    "source": "crt.sh",
                    "subdomains": [],
                    "error": f"crt.sh returned HTTP {resp.status_code}",
                }
            rows = resp.json()
            found = set()
            for row in rows[:300]:
                name_val = row.get("name_value", "")
                for line in name_val.splitlines():
                    sub = line.strip().lower().lstrip("*.")
                    if sub.endswith(root_domain) and " " not in sub:
                        found.add(sub)
            return {
                "available": True,
                "source": "crt.sh",
                "subdomains": sorted(found)[:50],
            }
    except Exception as exc:
        return {
            "available": False,
            "source": "crt.sh",
            "subdomains": [],
            "error": f"CT log lookup unavailable: {type(exc).__name__}",
        }


def run_reconnaissance(
    target_value: str,
    target_type: str,
    *,
    profile: str = "standard_safe",
    rate_limit_rps: float = 5.0,
    log_cb: Optional[Callable[[str, str, str], None]] = None,
) -> Dict[str, Any]:
    """Run full modular reconnaissance pipeline for an authorized target."""
    limiter = RateLimiter(rate_limit_rps)
    hostname, base_url, _ = normalize_target(target_value, target_type)

    if log_cb:
        log_cb("INFO", "recon", f"Starting reconnaissance for {hostname} (profile={profile})")

    limiter.wait()
    dns_info = lookup_dns_records(hostname)
    if log_cb:
        a_count = len(dns_info["records"].get("A", []))
        log_cb("INFO", "recon", f"DNS lookup complete: {a_count} A records, SPF={dns_info['spf_present']}, DMARC={dns_info['dmarc_present']}")

    limiter.wait()
    tls_info = inspect_tls_certificate(hostname)
    if log_cb:
        if tls_info.get("available"):
            log_cb("INFO", "recon", f"TLS inspection complete: {tls_info.get('tls_version', 'N/A')} verified={tls_info.get('verified')}")
        else:
            log_cb("WARN", "recon", f"TLS inspection unavailable: {tls_info.get('error', 'unknown')}")

    limiter.wait()
    http_info = inspect_http_and_tech(base_url)
    if log_cb:
        if http_info.get("available"):
            log_cb("INFO", "recon", f"HTTP probe {http_info.get('final_url')} -> {http_info.get('status_code')}, tech={http_info.get('technologies')}")
        else:
            log_cb("WARN", "recon", f"HTTP probe unreachable: {http_info.get('error')}")

    rdap_info: Dict[str, Any] = {"available": False, "skipped": True}
    subdomain_info: Dict[str, Any] = {"available": False, "subdomains": [], "skipped": True}

    if profile in ("standard_safe", "deep_audit"):
        limiter.wait()
        rdap_info = lookup_rdap_whois(hostname)
        if log_cb:
            status_msg = "complete" if rdap_info.get("available") else rdap_info.get("error", "unavailable")
            log_cb("INFO", "recon", f"RDAP/WHOIS lookup: {status_msg}")

        limiter.wait()
        subdomain_info = discover_subdomains_ct(hostname)
        if log_cb:
            if subdomain_info.get("available"):
                log_cb("INFO", "recon", f"Discovered {len(subdomain_info['subdomains'])} subdomains via Certificate Transparency")
            else:
                log_cb("WARN", "recon", f"Subdomain CT lookup unavailable: {subdomain_info.get('error')}")

    return {
        "hostname": hostname,
        "base_url": base_url,
        "dns": dns_info,
        "tls": tls_info,
        "http": {k: v for k, v in http_info.items() if k != "body_snippet"},
        "http_raw": http_info,
        "rdap": rdap_info,
        "subdomains": subdomain_info,
    }
