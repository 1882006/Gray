export type UserRole = "admin" | "analyst" | "viewer";

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  last_login_at?: string | null;
}

export interface ScopeRules {
  allowed_domains: string[];
  allowed_cidrs: string[];
  excluded_paths: string[];
  rate_limit_rps: number;
  allow_active_checks: boolean;
}

export interface Target {
  id: number;
  name: string;
  target_value: string;
  target_type: "domain" | "web_app" | "ip_host" | "cidr";
  description: string;
  authorization_confirmed: boolean;
  authorization_reference: string;
  authorized_by: string;
  scope_rules: ScopeRules;
  created_at: string;
  updated_at: string;
}

export interface Asset {
  id: number;
  target_id: number;
  asset_type: string;
  value: string;
  ip_address: string;
  ports: Array<{ port: number; protocol: string; state: string; service: string; banner?: string; product?: string; version?: string }>;
  technologies: string[];
  metadata_json: Record<string, any>;
  risk_score: number;
  status: string;
  first_seen: string;
  last_seen: string;
}

export interface Scan {
  id: number;
  target_id: number;
  scan_type: "recon" | "vulnerability" | "web_security" | "network" | "full";
  profile: "passive" | "standard_safe" | "deep_audit";
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  progress: number;
  current_stage: string;
  cancel_requested: boolean;
  summary: Record<string, any>;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

export interface ScanLog {
  id: number;
  scan_id: number;
  level: string;
  module: string;
  message: string;
  details: Record<string, any>;
  created_at: string;
}

export interface ScheduledScan {
  id: number;
  name: string;
  target_id: number;
  scan_type: string;
  profile: string;
  cron_expression: string;
  is_enabled: boolean;
  next_run_at?: string | null;
  last_run_at?: string | null;
  created_at: string;
}

export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info";
export type VulnStatus = "open" | "confirmed" | "false_positive" | "accepted_risk" | "remediated";

export interface Vulnerability {
  id: number;
  scan_id?: number | null;
  target_id: number;
  asset_id?: number | null;
  title: string;
  module: string;
  category: string;
  owasp_category: string;
  severity: Severity;
  cvss_score: number;
  cvss_vector: string;
  cve_id?: string | null;
  status: VulnStatus;
  description: string;
  evidence: string;
  impact: string;
  remediation: string;
  references: string[];
  analyst_notes: string;
  created_at: string;
  updated_at: string;
}

export interface CVEEntry {
  id: number;
  cve_id: string;
  title: string;
  description: string;
  cvss_score: number;
  cvss_vector: string;
  severity: string;
  published_date: string;
  affected_product: string;
  affected_versions: string;
  cpe: string;
  remediation: string;
  references: string[];
  source: string;
}

export interface DashboardOverview {
  kpis: {
    total_targets: number;
    total_assets: number;
    total_vulnerabilities: number;
    critical_vulnerabilities: number;
    high_risk_findings: number;
    completed_assessments: number;
  };
  severity_distribution: Array<{ severity: string; count: number }>;
  assessment_history: Array<{ date: string; completed: number; failed: number; total: number }>;
  recent_activity: Array<{
    id: number;
    action: string;
    actor_email: string;
    resource_type: string;
    resource_id: string;
    status: string;
    created_at: string;
  }>;
  active_scans: Array<{
    id: number;
    target_id: number;
    scan_type: string;
    status: string;
    progress: number;
    current_stage: string;
  }>;
}

export interface AuditLogEntry {
  id: number;
  actor_email: string;
  action: string;
  resource_type: string;
  resource_id: string;
  status: string;
  ip_address: string;
  details: Record<string, any>;
  created_at: string;
}
