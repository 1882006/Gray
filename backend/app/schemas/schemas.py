from datetime import datetime
import re
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


# ─── Auth & Users ────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        val = v.strip().lower()
        if not EMAIL_REGEX.match(val):
            raise ValueError("Invalid email address format")
        return val


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: "UserOut"


class RefreshRequest(BaseModel):
    refresh_token: str


class UserCreate(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role: Literal["admin", "analyst", "viewer"] = "analyst"

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        val = v.strip().lower()
        if not EMAIL_REGEX.match(val):
            raise ValueError("Invalid email address format")
        return val


class UserUpdate(BaseModel):
    full_name: Optional[str] = Field(None, min_length=2, max_length=120)
    role: Optional[Literal["admin", "analyst", "viewer"]] = None
    is_active: Optional[bool] = None
    password: Optional[str] = Field(None, min_length=8, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: Optional[datetime] = None


# ─── Targets & Scope ─────────────────────────────────────────────────────────────

class ScopeRules(BaseModel):
    allowed_domains: List[str] = Field(default_factory=list)
    allowed_cidrs: List[str] = Field(default_factory=list)
    excluded_paths: List[str] = Field(default_factory=list)
    rate_limit_rps: float = Field(default=5.0, ge=0.5, le=20.0)
    allow_active_checks: bool = True


class TargetCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    target_value: str = Field(..., min_length=3, max_length=512)
    target_type: Literal["domain", "web_app", "ip_host", "cidr"] = "domain"
    description: str = Field(default="", max_length=2000)
    authorization_confirmed: bool = False
    authorization_reference: str = Field(default="", max_length=200)
    authorized_by: str = Field(default="", max_length=150)
    scope_rules: ScopeRules = Field(default_factory=ScopeRules)

    @field_validator("target_value")
    @classmethod
    def sanitize_target(cls, v: str) -> str:
        val = v.strip()
        if any(ch in val for ch in [" ", ";", "|", "&", "`", "$", "\n", "\r"]):
            raise ValueError("Target value contains disallowed characters")
        return val


class TargetUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=150)
    description: Optional[str] = Field(None, max_length=2000)
    authorization_confirmed: Optional[bool] = None
    authorization_reference: Optional[str] = Field(None, max_length=200)
    authorized_by: Optional[str] = Field(None, max_length=150)
    scope_rules: Optional[ScopeRules] = None


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    target_value: str
    target_type: str
    description: str
    authorization_confirmed: bool
    authorization_reference: str
    authorized_by: str
    scope_rules: Dict[str, Any]
    created_by_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime


# ─── Assets ──────────────────────────────────────────────────────────────────────

class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_id: int
    asset_type: str
    value: str
    ip_address: str
    ports: List[Dict[str, Any]]
    technologies: List[str]
    metadata_json: Dict[str, Any]
    risk_score: float
    status: str
    first_seen: datetime
    last_seen: datetime


# ─── Scans & Logs ────────────────────────────────────────────────────────────────

class ScanCreate(BaseModel):
    target_id: int
    scan_type: Literal["recon", "vulnerability", "web_security", "network", "full"] = "full"
    profile: Literal["passive", "standard_safe", "deep_audit"] = "standard_safe"
    authorization_attestation: bool = Field(
        ...,
        description="Explicit confirmation that active assessment is authorized for this target.",
    )
    options: Dict[str, Any] = Field(default_factory=dict)


class ScanLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    level: str
    module: str
    message: str
    details: Dict[str, Any]
    created_at: datetime


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_id: int
    created_by_id: Optional[int] = None
    scan_type: str
    profile: str
    status: str
    progress: int
    current_stage: str
    cancel_requested: bool
    celery_task_id: Optional[str] = None
    summary: Dict[str, Any]
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime


class ScheduledScanCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    target_id: int
    scan_type: Literal["recon", "vulnerability", "web_security", "network", "full"] = "vulnerability"
    profile: Literal["passive", "standard_safe", "deep_audit"] = "standard_safe"
    cron_expression: str = Field(..., min_length=5, max_length=64)
    is_enabled: bool = True


class ScheduledScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    target_id: int
    scan_type: str
    profile: str
    cron_expression: str
    is_enabled: bool
    next_run_at: Optional[datetime] = None
    last_run_at: Optional[datetime] = None
    created_at: datetime


# ─── Vulnerabilities & CVEs ──────────────────────────────────────────────────────

class VulnerabilityUpdate(BaseModel):
    status: Optional[Literal["open", "confirmed", "false_positive", "accepted_risk", "remediated"]] = None
    analyst_notes: Optional[str] = Field(None, max_length=4000)


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: Optional[int] = None
    target_id: int
    asset_id: Optional[int] = None
    title: str
    module: str
    category: str
    owasp_category: str
    severity: str
    cvss_score: float
    cvss_vector: str
    cve_id: Optional[str] = None
    status: str
    description: str
    evidence: str
    impact: str
    remediation: str
    references: List[str]
    analyst_notes: str
    created_at: datetime
    updated_at: datetime


class CVEOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    cve_id: str
    title: str
    description: str
    cvss_score: float
    cvss_vector: str
    severity: str
    published_date: str
    affected_product: str
    affected_versions: str
    cpe: str
    remediation: str
    references: List[str]
    source: str


# ─── Network & Firewall Auditing ─────────────────────────────────────────────────

class FirewallRuleInput(BaseModel):
    rule_id: str = Field(..., min_length=1, max_length=64)
    direction: Literal["inbound", "outbound"] = "inbound"
    action: Literal["allow", "deny"] = "allow"
    protocol: Literal["tcp", "udp", "any", "icmp"] = "tcp"
    source: str = Field(..., min_length=1, max_length=128)
    destination_port: str = Field(..., min_length=1, max_length=64)
    description: str = Field(default="", max_length=255)


class FirewallAuditRequest(BaseModel):
    target_id: Optional[int] = None
    rules: List[FirewallRuleInput] = Field(..., min_length=1, max_length=500)


class NmapImportRequest(BaseModel):
    target_id: int
    xml_content: str = Field(..., min_length=20, max_length=2_000_000)


# ─── Audit Log & Settings ────────────────────────────────────────────────────────

class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: Optional[int] = None
    actor_email: str
    action: str
    resource_type: str
    resource_id: str
    status: str
    ip_address: str
    details: Dict[str, Any]
    created_at: datetime


class SafetySettingsUpdate(BaseModel):
    default_rate_limit_rps: float = Field(default=5.0, ge=0.5, le=20.0)
    default_request_timeout_sec: float = Field(default=8.0, ge=1.0, le=30.0)
    allow_private_network_scans: bool = False
    require_authorization_reference: bool = True
    max_scan_concurrency: int = Field(default=4, ge=1, le=16)


TokenResponse.model_rebuild()
