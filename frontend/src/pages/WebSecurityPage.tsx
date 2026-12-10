import { useEffect, useState } from "react";
import { Globe, Plug, ShieldAlert } from "lucide-react";
import { api } from "../lib/api";
import type { Target } from "../types";
import { EmptyState, ErrorBanner, PageHeader, SeverityBadge } from "../components/UI";

export function WebSecurityPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [selectedId, setSelectedId] = useState(0);
  const [profile, setProfile] = useState("standard_safe");
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<Record<string, any> | null>(null);
  const [connector, setConnector] = useState<Record<string, any> | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([api.listTargets(), api.getWebConnector()])
      .then(([tList, conn]) => {
        setTargets(tList);
        setConnector(conn);
        if (tList.length) {
          const auth = tList.find((t) => t.authorization_confirmed) || tList[0];
          setSelectedId(auth.id);
        }
      })
      .catch((e) => setError(e.message));
  }, []);

  const handleRun = async () => {
    if (!selectedId) return;
    setError("");
    setRunning(true);
    try {
      const data = await api.runWebSecurity(selectedId, profile);
      setResult(data);
    } catch (err: any) {
      setError(err.message || "Web security assessment failed");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Web Security Assessment"
        subtitle="Non-destructive session cookie, CSRF, CORS, authentication transport, CSP XSS-defense, and sensitive path checks."
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {connector && (
        <div className="gray-card p-4 mb-6 flex items-start justify-between gap-4 border-[#06B6D4]/30">
          <div className="flex items-start gap-3">
            <Plug className="h-5 w-5 text-[#06B6D4] mt-0.5 shrink-0" />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold text-white">{connector.name}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                    connector.configured
                      ? "bg-[#00E599]/15 text-[#00E599]"
                      : "bg-slate-800 text-slate-300"
                  }`}
                >
                  {connector.status}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">{connector.notes}</p>
            </div>
          </div>
        </div>
      )}

      <div className="gray-card p-5 mb-6">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div className="md:col-span-2">
            <label className="block text-xs font-medium text-slate-300 mb-1">Authorized Web Target</label>
            <select
              value={selectedId}
              onChange={(e) => setSelectedId(Number(e.target.value))}
              className="gray-input w-full"
            >
              <option value={0}>Select target...</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.target_value}) {t.authorization_confirmed ? "✓" : "⚠ Unverified"}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Check Depth</label>
            <select
              value={profile}
              onChange={(e) => setProfile(e.target.value)}
              className="gray-input w-full"
            >
              <option value="passive">Passive Header & Cookie Analysis</option>
              <option value="standard_safe">Standard Safe (+ Forms & Metadata Paths)</option>
            </select>
          </div>
          <button
            onClick={handleRun}
            disabled={!selectedId || running}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9] disabled:opacity-50"
          >
            <Globe className={`h-4 w-4 ${running ? "animate-spin" : ""}`} />
            <span>{running ? "Assessing..." : "Run Web Audit"}</span>
          </button>
        </div>
      </div>

      {!result ? (
        <EmptyState
          title="Run Non-Destructive Web Posture Audit"
          description="Inspects Set-Cookie flags, CSRF tokens, CORS policies, form HTTPS enforcement, directory listing signatures, and sensitive metadata exposure without sending exploit payloads."
        />
      ) : (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
            <div className="gray-card p-4">
              <p className="text-xs text-slate-400">HTTP Status</p>
              <p className="mt-1 text-2xl font-bold font-mono text-white">
                {result.summary?.status_code ?? "N/A"}
              </p>
            </div>
            <div className="gray-card p-4">
              <p className="text-xs text-slate-400">Cookies Inspected</p>
              <p className="mt-1 text-2xl font-bold text-[#06B6D4]">
                {result.summary?.cookies_inspected ?? 0}
              </p>
            </div>
            <div className="gray-card p-4">
              <p className="text-xs text-slate-400">Forms Inspected</p>
              <p className="mt-1 text-2xl font-bold text-[#7C3AED]">
                {result.summary?.forms_inspected ?? 0}
              </p>
            </div>
            <div className="gray-card p-4">
              <p className="text-xs text-slate-400">Posture Findings</p>
              <p className="mt-1 text-2xl font-bold text-[#00E599]">
                {result.findings?.length ?? 0}
              </p>
            </div>
          </div>

          <div className="space-y-3">
            {(result.findings || []).length === 0 ? (
              <div className="gray-card p-6 text-center text-sm text-[#00E599]">
                No web posture issues detected on the inspected endpoint.
              </div>
            ) : (
              result.findings.map((f: any, idx: number) => (
                <div key={idx} className="gray-card p-5 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="text-xs font-mono text-slate-400">CVSS {f.cvss_score}</span>
                    <span className="text-xs text-[#06B6D4]">{f.owasp_category}</span>
                  </div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-[#7C3AED]" />
                    {f.title}
                  </h3>
                  <p className="text-xs text-slate-300">{f.description}</p>
                  <p className="rounded bg-[#080B12] border border-slate-800 p-2 font-mono text-[11px] text-[#00E599]">
                    {f.evidence}
                  </p>
                  <p className="text-xs text-slate-400">
                    <strong className="text-slate-200">Remediation:</strong> {f.remediation}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
