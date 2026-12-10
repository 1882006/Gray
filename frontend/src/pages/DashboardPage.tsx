import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Bug,
  CheckCircle2,
  Plus,
  Server,
  ShieldAlert,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../lib/api";
import type { DashboardOverview, Target } from "../types";
import {
  ErrorBanner,
  LoadingState,
  PageHeader,
  StatCard,
  StatusBadge,
} from "../components/UI";
import { TargetAuthModal } from "../components/TargetAuthModal";

const SEV_COLORS: Record<string, string> = {
  Critical: "#EF4444",
  High: "#F97316",
  Medium: "#EAB308",
  Low: "#06B6D4",
  Info: "#64748B",
};

export function DashboardPage() {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [showTargetModal, setShowTargetModal] = useState(false);

  const load = async () => {
    try {
      const [overview, tList] = await Promise.all([api.dashboardOverview(), api.listTargets()]);
      setData(overview);
      setTargets(tList);
    } catch (err: any) {
      setError(err.message || "Failed to load dashboard");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    const timer = setInterval(load, 8000);
    return () => clearInterval(timer);
  }, []);

  if (loading && !data) return <LoadingState label="Loading GRAY Command Center..." />;

  return (
    <div>
      <PageHeader
        title="Security Operations Overview"
        subtitle="Real-time vulnerability posture, discovered attack surface, and authorized assessment telemetry."
        actions={
          <>
            <button
              onClick={() => setShowTargetModal(true)}
              className="inline-flex items-center gap-2 rounded-lg border border-[#06B6D4]/40 bg-[#06B6D4]/10 px-3.5 py-2 text-sm font-medium text-[#06B6D4] hover:bg-[#06B6D4]/20"
            >
              <Plus className="h-4 w-4" />
              <span>Register Target</span>
            </button>
            <Link
              to="/vulnerabilities"
              className="inline-flex items-center gap-2 rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9]"
            >
              <Activity className="h-4 w-4" />
              <span>Launch Assessment</span>
            </Link>
          </>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {data && (
        <>
          {/* KPI Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4 mb-6">
            <StatCard
              label="Assets Discovered"
              value={data.kpis.total_assets}
              sub={`${data.kpis.total_targets} registered targets`}
              icon={<Server className="h-5 w-5" />}
              accentColor="#06B6D4"
            />
            <StatCard
              label="Total Vulnerabilities"
              value={data.kpis.total_vulnerabilities}
              sub="Active non-remediated"
              icon={<Bug className="h-5 w-5" />}
              accentColor="#7C3AED"
            />
            <StatCard
              label="Critical Vulns"
              value={data.kpis.critical_vulnerabilities}
              sub="Immediate action"
              icon={<ShieldAlert className="h-5 w-5" />}
              accentColor="#EF4444"
            />
            <StatCard
              label="High-Risk Findings"
              value={data.kpis.high_risk_findings}
              sub="Critical + High combined"
              icon={<AlertTriangle className="h-5 w-5" />}
              accentColor="#F97316"
            />
            <StatCard
              label="Completed Scans"
              value={data.kpis.completed_assessments}
              sub={`${data.active_scans.length} active now`}
              icon={<CheckCircle2 className="h-5 w-5" />}
              accentColor="#00E599"
            />
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
            <div className="gray-card p-5">
              <div className="mb-4 flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold text-white">Vulnerability Distribution</h2>
                  <p className="text-xs text-slate-400">Active findings grouped by CVSS severity</p>
                </div>
              </div>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.severity_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="severity" stroke="#94A3B8" fontSize={12} />
                    <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0F1420",
                        borderColor: "#334155",
                        borderRadius: "8px",
                        color: "#F8FAFC",
                      }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {data.severity_distribution.map((entry) => (
                        <Cell
                          key={entry.severity}
                          fill={SEV_COLORS[entry.severity] || "#7C3AED"}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="gray-card p-5">
              <div className="mb-4 flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold text-white">Security Assessment History</h2>
                  <p className="text-xs text-slate-400">Daily scan execution trend</p>
                </div>
              </div>
              <div className="h-64">
                {data.assessment_history.length === 0 ? (
                  <div className="flex h-full items-center justify-center text-sm text-slate-500">
                    Launch an authorized assessment to populate timeline telemetry.
                  </div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={data.assessment_history}>
                      <defs>
                        <linearGradient id="compGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#00E599" stopOpacity={0.35} />
                          <stop offset="95%" stopColor="#00E599" stopOpacity={0} />
                        </linearGradient>
                        <linearGradient id="totGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#7C3AED" stopOpacity={0.35} />
                          <stop offset="95%" stopColor="#7C3AED" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis dataKey="date" stroke="#94A3B8" fontSize={12} />
                      <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0F1420",
                          borderColor: "#334155",
                          borderRadius: "8px",
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="total"
                        stroke="#7C3AED"
                        fillOpacity={1}
                        fill="url(#totGrad)"
                        name="Total Scans"
                      />
                      <Area
                        type="monotone"
                        dataKey="completed"
                        stroke="#00E599"
                        fillOpacity={1}
                        fill="url(#compGrad)"
                        name="Completed"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>
            </div>
          </div>

          {/* Bottom Panels: Recent Activity + Registered Targets */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="gray-card p-5">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">Recent Security Activity</h2>
                <Link to="/scans" className="text-xs text-[#06B6D4] hover:underline">
                  View Scan History
                </Link>
              </div>
              {data.recent_activity.length === 0 ? (
                <p className="py-8 text-center text-sm text-slate-500">No recent audit events recorded.</p>
              ) : (
                <div className="divide-y divide-slate-800/80">
                  {data.recent_activity.map((act) => (
                    <div key={act.id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                      <div className="min-w-0">
                        <p className="font-mono text-slate-200 truncate">{act.action}</p>
                        <p className="text-slate-500 truncate">
                          {act.actor_email} &bull; {act.resource_type} #{act.resource_id || "-"}
                        </p>
                      </div>
                      <div className="text-right shrink-0">
                        <StatusBadge status={act.status} />
                        <p className="mt-1 text-[10px] text-slate-500">
                          {new Date(act.created_at).toLocaleTimeString()}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="gray-card p-5">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">Authorized Targets</h2>
                <button
                  onClick={() => setShowTargetModal(true)}
                  className="text-xs text-[#00E599] hover:underline"
                >
                  + Add Target
                </button>
              </div>
              {targets.length === 0 ? (
                <p className="py-8 text-center text-sm text-slate-500">
                  No targets registered yet. Click "Register Target" to authorize an asset.
                </p>
              ) : (
                <div className="divide-y divide-slate-800/80">
                  {targets.slice(0, 6).map((t) => (
                    <div key={t.id} className="py-2.5 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-white truncate">{t.name}</p>
                        <p className="text-xs font-mono text-slate-400 truncate">{t.target_value}</p>
                      </div>
                      <span
                        className={`shrink-0 rounded-full px-2.5 py-0.5 text-[11px] font-medium border ${
                          t.authorization_confirmed
                            ? "bg-[#00E599]/10 text-[#00E599] border-[#00E599]/30"
                            : "bg-yellow-500/10 text-yellow-300 border-yellow-500/30"
                        }`}
                      >
                        {t.authorization_confirmed ? "Authorized" : "Unverified"}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      <TargetAuthModal
        open={showTargetModal}
        onClose={() => setShowTargetModal(false)}
        onCreated={() => load()}
      />
    </div>
  );
}
