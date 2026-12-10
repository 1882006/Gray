import { useEffect, useState } from "react";
import { Download, FileCode2, FileJson, FileText } from "lucide-react";
import { api } from "../lib/api";
import type { Target } from "../types";
import { EmptyState, ErrorBanner, LoadingState, PageHeader, SeverityBadge } from "../components/UI";

export function ReportsPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [selectedId, setSelectedId] = useState(0);
  const [includeFp, setIncludeFp] = useState(false);
  const [report, setReport] = useState<Record<string, any> | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .listTargets()
      .then((list) => {
        setTargets(list);
        if (list.length) setSelectedId(list[0].id);
      })
      .catch((e) => setError(e.message));
  }, []);

  useEffect(() => {
    if (!selectedId) {
      setReport(null);
      return;
    }
    setLoading(true);
    api
      .previewReport(selectedId, includeFp)
      .then(setReport)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [selectedId, includeFp]);

  const handleExport = async (fmt: "pdf" | "html" | "json") => {
    if (!selectedId) return;
    setError("");
    try {
      await api.downloadReport(selectedId, fmt, includeFp);
    } catch (err: any) {
      setError(err.message || "Export failed");
    }
  };

  return (
    <div>
      <PageHeader
        title="Vulnerability Reports"
        subtitle="Generate executive summaries and technical evidence reports with one-click PDF, HTML, and JSON exports."
        actions={
          selectedId ? (
            <>
              <button
                onClick={() => handleExport("pdf")}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#7C3AED] px-3.5 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9]"
              >
                <Download className="h-4 w-4" />
                <span>Export PDF</span>
              </button>
              <button
                onClick={() => handleExport("html")}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#06B6D4]/40 bg-[#06B6D4]/10 px-3.5 py-2 text-sm font-medium text-[#06B6D4] hover:bg-[#06B6D4]/20"
              >
                <FileCode2 className="h-4 w-4" />
                <span>HTML</span>
              </button>
              <button
                onClick={() => handleExport("json")}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3.5 py-2 text-sm text-slate-200 hover:bg-slate-800"
              >
                <FileJson className="h-4 w-4" />
                <span>JSON</span>
              </button>
            </>
          ) : null
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="gray-card p-4 mb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex-1">
          <label className="block text-xs text-slate-400 mb-1">Report Target</label>
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(Number(e.target.value))}
            className="gray-input w-full sm:max-w-md"
          >
            <option value={0}>Select target...</option>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.target_value})
              </option>
            ))}
          </select>
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={includeFp}
            onChange={(e) => setIncludeFp(e.target.checked)}
            className="accent-[#7C3AED]"
          />
          <span>Include False Positives in Report</span>
        </label>
      </div>

      {!selectedId ? (
        <EmptyState title="Select a Target" description="Register and assess a target to generate exportable PDF, HTML, and JSON reports." />
      ) : loading ? (
        <LoadingState label="Compiling assessment report..." />
      ) : report ? (
        <div className="space-y-6">
          <div className="gray-card p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center gap-2 text-[#06B6D4] text-xs font-mono">
                  <FileText className="h-4 w-4" />
                  <span>{report.platform}</span>
                </div>
                <h2 className="mt-1 text-xl font-bold text-white">
                  {report.target?.name} ({report.target?.target_value})
                </h2>
              </div>
              <div className="text-left sm:text-right text-xs text-slate-400">
                <p>Risk Score: <strong className="text-[#00E599]">{report.overall_risk_score}/100 ({report.posture_rating})</strong></p>
                <p>Auth Ref: <span className="font-mono">{report.target?.authorization_reference || "N/A"}</span></p>
              </div>
            </div>

            <p className="text-sm text-slate-300 leading-relaxed">{report.executive_summary}</p>

            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-2">
              {Object.entries(report.severity_counts || {}).map(([sev, count]: [string, any]) => (
                <div key={sev} className="rounded-lg bg-[#080B12] border border-slate-800 p-3 text-center">
                  <p className="text-xs text-slate-400">{sev}</p>
                  <p className="mt-1 text-2xl font-bold text-white">{count}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-3">
            <h3 className="text-base font-semibold text-white">Findings Breakdown ({report.total_findings})</h3>
            {(report.vulnerabilities || []).length === 0 ? (
              <div className="gray-card p-6 text-center text-sm text-slate-400">
                No active findings recorded for this target.
              </div>
            ) : (
              report.vulnerabilities.map((v: any) => (
                <div key={v.id} className="gray-card p-5 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={v.severity} />
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-200">
                      CVSS {v.cvss_score}
                    </span>
                    {v.cve_id && (
                      <span className="rounded bg-[#06B6D4]/15 px-2 py-0.5 font-mono text-xs text-[#06B6D4]">
                        {v.cve_id}
                      </span>
                    )}
                  </div>
                  <h4 className="text-sm font-semibold text-white">{v.title}</h4>
                  <p className="text-xs text-slate-300">{v.description}</p>
                  <p className="rounded bg-[#080B12] border border-slate-800 p-2 font-mono text-[11px] text-[#00E599]">
                    {v.evidence}
                  </p>
                  <p className="text-xs text-slate-400"><strong className="text-slate-200">Impact:</strong> {v.impact}</p>
                  <p className="text-xs text-slate-400"><strong className="text-slate-200">Remediation:</strong> {v.remediation}</p>
                </div>
              ))
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
