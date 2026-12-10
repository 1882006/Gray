import ipaddress
import socket
import threading
import time
from typing import Optional, Tuple
from urllib.parse import urlparse

from app.core.config import get_settings
from app.models.models import Target


class RateLimiter:
    """Thread-safe token-interval rate limiter for non-destructive scanning."""

    def __init__(self, rps: float = 5.0):
        self.min_interval = 1.0 / max(0.5, min(rps, 20.0))
        self._lock = threading.Lock()
        self._last_ts = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_ts
            if elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self._last_ts = time.monotonic()


def normalize_target(target_value: str, target_type: str) -> Tuple[str, str, Optional[str]]:
    """
    Returns (hostname, base_url_or_host, scheme_if_web).
    Raises ValueError if target_value cannot be safely parsed.
    """
    raw = target_value.strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urlparse(raw)
        if not parsed.hostname:
            raise ValueError("Invalid URL target: missing hostname")
        port_part = f":{parsed.port}" if parsed.port else ""
        base_url = f"{parsed.scheme}://{parsed.hostname}{port_part}"
        return parsed.hostname.lower(), base_url, parsed.scheme.lower()

    host = raw.split("/")[0].split(":")[0].strip().lower()
    if not host:
        raise ValueError("Invalid target host")
    if target_type == "web_app":
        return host, f"https://{host}", "https"
    return host, host, None


def is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def verify_target_safety(target: Target) -> Tuple[bool, str, Optional[str]]:
    """
    Validates that a target is explicitly authorized and respects network safety boundaries.
    Returns (is_allowed, reason, resolved_ip).
    """
    if not target.authorization_confirmed:
        return False, "Target authorization_confirmed is false. Active assessment is blocked.", None

    settings = get_settings()
    try:
        hostname, _, _ = normalize_target(target.target_value, target.target_type)
    except ValueError as exc:
        return False, str(exc), None

    resolved_ip: Optional[str] = None
    try:
        resolved_ip = socket.gethostbyname(hostname)
    except OSError:
        resolved_ip = None

    if resolved_ip and is_private_or_reserved_ip(resolved_ip) and not settings.ALLOW_PRIVATE_NETWORK_SCANS:
        scope_cidrs = (target.scope_rules or {}).get("allowed_cidrs", [])
        if not scope_cidrs:
            return (
                False,
                f"Resolved IP {resolved_ip} is private/loopback/reserved and ALLOW_PRIVATE_NETWORK_SCANS is disabled.",
                resolved_ip,
            )

    return True, "Authorized and within configured safety boundaries.", resolved_ip
