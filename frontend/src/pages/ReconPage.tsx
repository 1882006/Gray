import { useEffect, useState } from "react";
import { Globe, Lock, Plus, Radar, Server } from "lucide-react";
import { api } from "../lib/api";
import type { Target } from "../types";
import { EmptyState, ErrorBanner, PageHeader } from "../components/UI";
import { TargetAuthModal } from "../components/TargetAuthModal";

export function ReconPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [selectedId, setSelectedId] = useState<number>(0);
  const [profile, setProfile] = useState("standard_safe");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<Record<string, any> | null>(null);
  const [showTargetModal, setShowTargetModal] = useState(false);

  const loadTargets = async () => {
    const list = await api.listTargets();
    setTargets(list);
    if (list.length && !selectedId) {
      const auth = list.find((t) => t.authorization_confirmed) || list[0];
      setSelectedId(auth.id);
    }
  };

  useEffect(() => {
    loadTargets().catch((e) => setError(e.message));
  }, []);

  const handleRunRecon = async () => {
    if (!selectedId) return;
    setError("");
    setRunning(true);
    try {
      const data = await api.runQuickRecon(selectedId, profile);
      setResult(data);
    } catch (err: any) {
      setError(err.message || "Reconnaissance failed");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Reconnaissance & OSINT"
        subtitle="DNS records, RDAP/WHOIS registration, SSL/TLS inspection, HTTP headers, tech stack, and CT subdomain discovery."
        actions={
          <button
            onClick={() => setShowTargetModal(true)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3.5 py-2 text-sm text-slate-200 hover:bg-slate-800"
          >
            <Plus className="h-4 w-4" />
            <span>New Target</span>
          </button>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="gray-card p-5 mb-6">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div className="md:col-span-2">
            <label className="block text-xs font-medium text-slate-300 mb-1">Authorized Target</label>
            <select
              value={selectedId}
              onChange={(e) => setSelectedId(Number(e.target.value))}
              className="gray-input w-full"
            >
              <option value={0}>Select a target...</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.target_value}) {t.authorization_confirmed ? "✓ Authorized" : "⚠ Unverified"}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Recon Profile</label>
            <select
              value={profile}
              onChange={(e) => setProfile(e.target.value)}
              className="gray-input w-full"
            >
              <option value="passive">Passive (DNS / TLS / HTTP)</option>
              <option value="standard_safe">Standard (+ RDAP & CT Subdomains)</option>
              <option value="deep_audit">Deep Audit</option>
            </select>
          </div>
          <button
            onClick={handleRunRecon}
            disabled={!selectedId || running}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9] disabled:opacity-50"
          >
            <Radar className={`h-4 w-4 ${running ? "animate-spin" : ""}`} />
            <span>{running ? "Probing..." : "Run Reconnaissance"}</span>
          </button>
        </div>
      </div>

      {!result ? (
        <EmptyState
          title="Ready for Target Reconnaissance"
          description="Select an authorized target above and run reconnaissance to inspect DNS, WHOIS/RDAP, TLS certificates, HTTP response headers, and technology fingerprints."
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* DNS Card */}
          <div className="gray-card p-5">
            <div className="flex items-center gap-2 mb-3 text-[#06B6D4]">
              <Server className="h-4 w-4" />
              <h3 className="text-sm font-semibold text-white">DNS Record Analysis ({result.hostname})</h3>
            </div>
            <div className="mb-3 flex gap-2 text-xs">
              <span className={`rounded px-2 py-0.5 ${result.dns?.spf_present ? "bg-[#00E599]/15 text-[#00E599]" : "bg-yellow-500/15 text-yellow-300"}`}>
                SPF: {result.dns?.spf_present ? "Present" : "Missing"}
              </span>
              <span className={`rounded px-2 py-0.5 ${result.dns?.dmarc_present ? "bg-[#00E599]/15 text-[#00E599]" : "bg-yellow-500/15 text-yellow-300"}`}>
                DMARC: {result.dns?.dmarc_present ? "Present" : "Missing"}
              </span>
            </div>
            <div className="space-y-2 text-xs font-mono">
              {Object.entries(result.dns?.records || {}).map(([rtype, vals]: [string, any]) => (
                <div key={rtype} className="rounded bg-[#080B12] p-2 border border-slate-800">
                  <span className="text-[#06B6D4] font-semibold">{rtype}:</span>{" "}
                  <span className="text-slate-300">{vals.length ? vals.join(", ") : "—"}</span>
                </div>
              ))}
            </div>
          </div>

          {/* TLS Card */}
          <div className="gray-card p-5">
            <div className="flex items-center gap-2 mb-3 text-[#00E599]">
              <Lock className="h-4 w-4" />
              <h3 className="text-sm font-semibold text-white">SSL/TLS Certificate Inspection</h3>
            </div>
            {result.tls?.available ? (
              <div className="space-y-2 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  <div className="rounded bg-[#080B12] p-2.5 border border-slate-800">
                    <p className="text-slate-400">Protocol</p>
                    <p className="font-mono text-white mt-0.5">{result.tls.tls_version || "N/A"}</p>
                  </div>
                  <div className="rounded bg-[#080B12] p-2.5 border border-slate-800">
                    <p className="text-slate-400">Days Remaining</p>
                    <p className="font-mono text-[#00E599] mt-0.5">{result.tls.days_remaining ?? "N/A"}</p>
                  </div>
                </div>
                <div className="rounded bg-[#080B12] p-2.5 border border-slate-800 font-mono space-y-1">
                  <p><span className="text-slate-400">Subject CN:</span> {result.tls.subject_cn}</p>
                  <p><span className="text-slate-400">Issuer:</span> {result.tls.issuer_org}</p>
                  <p><span className="text-slate-400">Cipher:</span> {result.tls.cipher_suite}</p>
                  <p><span className="text-slate-400">Expires:</span> {result.tls.not_after}</p>
                </div>
              </div>
            ) : (
              <p className="text-sm text-slate-400">{result.tls?.error || "TLS unavailable"}</p>
            )}
          </div>

          {/* HTTP & Tech Stack */}
          <div className="gray-card p-5">
            <div className="flex items-center gap-2 mb-3 text-[#7C3AED]">
              <Globe className="h-4 w-4" />
              <h3 className="text-sm font-semibold text-white">HTTP Headers & Technology Stack</h3>
            </div>
            {result.http?.available ? (
              <>
                <div className="mb-3 flex flex-wrap gap-1.5">
                  {(result.http.technologies || []).length === 0 ? (
                    <span className="text-xs text-slate-400">No stack banners exposed</span>
                  ) : (
                    result.http.technologies.map((tech: string) => (
                      <span key={tech} className="rounded-full bg-[#7C3AED]/20 border border-[#7C3AED]/40 px-2.5 py-0.5 text-xs text-[#C4B5FD]">
                        {tech}
                      </span>
                    ))
                  )}
                </div>
                <div className="max-h-56 overflow-y-auto rounded bg-[#080B12] p-3 border border-slate-800 font-mono text-[11px] space-y-1">
                  {Object.entries(result.http.headers || {}).map(([k, v]: [string, any]) => (
                    <div key={k} className="break-all">
                      <span className="text-[#06B6D4]">{k}:</span> <span className="text-slate-300">{String(v)}</span>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <p className="text-sm text-slate-400">{result.http?.error || "HTTP unavailable"}</p>
            )}
          </div>

          {/* RDAP & Subdomains */}
          <div className="gray-card p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-white mb-2">RDAP / WHOIS Information</h3>
              {result.rdap?.available ? (
                <div className="rounded bg-[#080B12] p-3 border border-slate-800 text-xs font-mono space-y-1">
                  <p><span className="text-slate-400">Domain:</span> {result.rdap.domain}</p>
                  <p><span className="text-slate-400">Status:</span> {(result.rdap.status || []).join(", ")}</p>
                  <p><span className="text-slate-400">Nameservers:</span> {(result.rdap.nameservers || []).join(", ")}</p>
                </div>
              ) : (
                <p className="text-xs text-slate-400">{result.rdap?.error || "RDAP lookup skipped or unavailable"}</p>
              )}
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white mb-2">
                Certificate Transparency Subdomains ({result.subdomains?.subdomains?.length || 0})
              </h3>
              {result.subdomains?.available ? (
                <div className="max-h-36 overflow-y-auto flex flex-wrap gap-1.5">
                  {result.subdomains.subdomains.map((s: string) => (
                    <span key={s} className="rounded bg-[#080B12] border border-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                      {s}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-400">{result.subdomains?.error || "CT lookup skipped or unavailable"}</p>
              )}
            </div>
          </div>
        </div>
      )}

      <TargetAuthModal open={showTargetModal} onClose={() => setShowTargetModal(false)} onCreated={() => loadTargets()} />
    </div>
  );
}
