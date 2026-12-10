import type {
  Asset,
  AuditLogEntry,
  CVEEntry,
  DashboardOverview,
  Scan,
  ScanLog,
  ScheduledScan,
  Target,
  User,
  Vulnerability,
} from "../types";

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "") + "/api/v1";

const ACCESS_KEY = "gray_access_token";
const REFRESH_KEY = "gray_refresh_token";

export function getStoredTokens() {
  return {
    access: localStorage.getItem(ACCESS_KEY),
    refresh: localStorage.getItem(REFRESH_KEY),
  };
}

export function setStoredTokens(access: string, refresh: string) {
  localStorage.setItem(ACCESS_KEY, access);
  localStorage.setItem(REFRESH_KEY, refresh);
}

export function clearStoredTokens() {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

async function request<T>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
  const { access, refresh } = getStoredTokens();
  const headers = new Headers(init.headers || {});
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (access) {
    headers.set("Authorization", `Bearer ${access}`);
  }

  const resp = await fetch(`${API_BASE}${path}`, { ...init, headers });

  if (resp.status === 401 && retry && refresh && !path.startsWith("/auth/")) {
    const refreshResp = await fetch(`${API_BASE}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: refresh }),
    });
    if (refreshResp.ok) {
      const data = await refreshResp.json();
      setStoredTokens(data.access_token, data.refresh_token);
      return request<T>(path, init, false);
    }
    clearStoredTokens();
  }

  if (!resp.ok) {
    let message = `Request failed (${resp.status})`;
    try {
      const errBody = await resp.json();
      if (typeof errBody.detail === "string") {
        message = errBody.detail;
      } else if (Array.isArray(errBody.detail)) {
        message = errBody.detail.map((d: any) => d.msg).join(", ");
      }
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(message);
  }

  if (resp.status === 204) {
    return undefined as T;
  }
  return resp.json() as Promise<T>;
}

export const api = {
  // Auth
  bootstrapStatus: () => request<{ initialized: boolean }>("/auth/bootstrap-status"),
  bootstrapAdmin: (body: { email: string; full_name: string; password: string }) =>
    request<{ access_token: string; refresh_token: string; user: User }>("/auth/bootstrap", {
      method: "POST",
      body: JSON.stringify({ ...body, role: "admin" }),
    }),
  login: (email: string, password: string) =>
    request<{ access_token: string; refresh_token: string; user: User }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  me: () => request<User>("/auth/me"),

  // Dashboard
  dashboardOverview: () => request<DashboardOverview>("/dashboard/overview"),

  // Targets
  listTargets: () => request<Target[]>("/targets"),
  createTarget: (body: Partial<Target>) =>
    request<Target>("/targets", { method: "POST", body: JSON.stringify(body) }),
  updateTarget: (id: number, body: Partial<Target>) =>
    request<Target>(`/targets/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteTarget: (id: number) => request<void>(`/targets/${id}`, { method: "DELETE" }),

  // Assets
  listAssets: (params?: { target_id?: number; asset_type?: string; search?: string }) => {
    const sp = new URLSearchParams();
    if (params?.target_id) sp.set("target_id", String(params.target_id));
    if (params?.asset_type) sp.set("asset_type", params.asset_type);
    if (params?.search) sp.set("search", params.search);
    const qs = sp.toString();
    return request<Asset[]>(`/assets${qs ? `?${qs}` : ""}`);
  },
  deleteAsset: (id: number) => request<void>(`/assets/${id}`, { method: "DELETE" }),

  // Scans & Schedules
  listScans: (targetId?: number) =>
    request<Scan[]>(`/scans${targetId ? `?target_id=${targetId}` : ""}`),
  launchScan: (body: {
    target_id: number;
    scan_type: Scan["scan_type"];
    profile: Scan["profile"];
    authorization_attestation: boolean;
  }) => request<Scan>("/scans", { method: "POST", body: JSON.stringify(body) }),
  getScan: (id: number) => request<Scan>(`/scans/${id}`),
  getScanLogs: (id: number) => request<ScanLog[]>(`/scans/${id}/logs`),
  cancelScan: (id: number) => request<Scan>(`/scans/${id}/cancel`, { method: "POST" }),

  listSchedules: () => request<ScheduledScan[]>("/schedules"),
  createSchedule: (body: {
    name: string;
    target_id: number;
    scan_type: string;
    profile: string;
    cron_expression: string;
  }) => request<ScheduledScan>("/schedules", { method: "POST", body: JSON.stringify(body) }),
  toggleSchedule: (id: number) => request<ScheduledScan>(`/schedules/${id}/toggle`, { method: "PATCH" }),
  deleteSchedule: (id: number) => request<void>(`/schedules/${id}`, { method: "DELETE" }),

  // Modules
  runQuickRecon: (target_id: number, profile = "standard_safe") =>
    request<Record<string, any>>("/recon/run", {
      method: "POST",
      body: JSON.stringify({ target_id, profile }),
    }),
  runWebSecurity: (target_id: number, profile = "standard_safe") =>
    request<Record<string, any>>("/web-security/run", {
      method: "POST",
      body: JSON.stringify({ target_id, profile }),
    }),
  getWebConnector: () => request<Record<string, any>>("/web-security/connector"),
  getNetworkConnector: () => request<Record<string, any>>("/network/connector"),
  auditFirewall: (body: { target_id?: number; rules: any[] }) =>
    request<Record<string, any>>("/network/firewall-audit", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  importNmapXml: (target_id: number, xml_content: string) =>
    request<Record<string, any>>("/network/nmap-import", {
      method: "POST",
      body: JSON.stringify({ target_id, xml_content }),
    }),

  // Vulnerabilities
  listVulnerabilities: (params?: {
    target_id?: number;
    severity?: string;
    status_filter?: string;
    module?: string;
    search?: string;
  }) => {
    const sp = new URLSearchParams();
    if (params?.target_id) sp.set("target_id", String(params.target_id));
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.status_filter) sp.set("status_filter", params.status_filter);
    if (params?.module) sp.set("module", params.module);
    if (params?.search) sp.set("search", params.search);
    const qs = sp.toString();
    return request<Vulnerability[]>(`/vulnerabilities${qs ? `?${qs}` : ""}`);
  },
  updateVulnerability: (id: number, body: { status?: string; analyst_notes?: string }) =>
    request<Vulnerability>(`/vulnerabilities/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),

  // CVE Intelligence
  listLocalCves: (q?: string, severity?: string) => {
    const sp = new URLSearchParams();
    if (q) sp.set("q", q);
    if (severity) sp.set("severity", severity);
    const qs = sp.toString();
    return request<CVEEntry[]>(`/cve${qs ? `?${qs}` : ""}`);
  },
  searchNvdLive: (keyword: string) =>
    request<Record<string, any>>(`/cve/nvd-search?keyword=${encodeURIComponent(keyword)}`),

  // Reports
  previewReport: (targetId: number, includeFalsePositives = false) =>
    request<Record<string, any>>(
      `/reports/preview/${targetId}?include_false_positives=${includeFalsePositives}`
    ),
  downloadReport: async (targetId: number, fmt: "pdf" | "html" | "json", includeFalsePositives = false) => {
    const { access } = getStoredTokens();
    const resp = await fetch(
      `${API_BASE}/reports/export/${targetId}?fmt=${fmt}&include_false_positives=${includeFalsePositives}`,
      { headers: access ? { Authorization: `Bearer ${access}` } : {} }
    );
    if (!resp.ok) {
      throw new Error(`Export failed (${resp.status})`);
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `gray_report_target_${targetId}.${fmt}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  // Settings & Admin
  getSettings: () => request<Record<string, any>>("/settings"),
  updateSafetySettings: (body: Record<string, any>) =>
    request<Record<string, any>>("/settings/safety", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  listUsers: () => request<User[]>("/users"),
  createUser: (body: { email: string; full_name: string; password: string; role: string }) =>
    request<User>("/users", { method: "POST", body: JSON.stringify(body) }),
  updateUser: (id: number, body: { full_name?: string; role?: string; is_active?: boolean; password?: string }) =>
    request<User>(`/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  listAuditLogs: () => request<AuditLogEntry[]>("/audit-logs"),
};
