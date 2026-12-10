import { useEffect, useState } from "react";
import { Database, ExternalLink, Globe, Search } from "lucide-react";
import { api } from "../lib/api";
import type { CVEEntry } from "../types";
import { EmptyState, ErrorBanner, LoadingState, PageHeader, SeverityBadge } from "../components/UI";

export function CveIntelPage() {
  const [cves, setCves] = useState<CVEEntry[]>([]);
  const [nvdResults, setNvdResults] = useState<any[] | null>(null);
  const [nvdStatus, setNvdStatus] = useState<string>("");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [loading, setLoading] = useState(true);
  const [searchingNvd, setSearchingNvd] = useState(false);
  const [error, setError] = useState("");

  const loadLocal = async () => {
    setLoading(true);
    try {
      const data = await api.listLocalCves(query || undefined, severity || undefined);
      setCves(data);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadLocal();
  }, [severity]);

  const handleNvdSearch = async () => {
    if (query.trim().length < 2) {
      setError("Enter at least 2 characters (e.g. openssl, nginx, apache) to query NIST NVD.");
      return;
    }
    setError("");
    setSearchingNvd(true);
    setNvdStatus("");
    try {
      const res = await api.searchNvdLive(query.trim());
      if (res.available) {
        setNvdResults(res.results || []);
        setNvdStatus(`Live NIST NVD API v2.0 returned ${res.results?.length || 0} of ${res.total_results || 0} matches.`);
      } else {
        setNvdResults([]);
        setNvdStatus(res.error || "NIST NVD API unavailable.");
      }
    } catch (err: any) {
      setError(err.message);
    } finally {
      setSearchingNvd(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="CVE Intelligence"
        subtitle="Local vulnerability knowledge base paired with live NIST NVD API v2.0 queries and CVSS v3.1 scoring."
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="gray-card p-4 mb-6 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadLocal()}
            placeholder="Search CVE ID, product (nginx, openssh, postgresql)..."
            className="gray-input w-full pl-9"
          />
        </div>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="gray-input sm:w-40">
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
        <button onClick={loadLocal} className="rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-medium text-white hover:bg-[#6D28D9]">
          Search Catalog
        </button>
        <button
          onClick={handleNvdSearch}
          disabled={searchingNvd}
          className="inline-flex items-center justify-center gap-2 rounded-lg border border-[#06B6D4]/40 bg-[#06B6D4]/10 px-4 py-2 text-sm font-medium text-[#06B6D4] hover:bg-[#06B6D4]/20 disabled:opacity-50"
        >
          <Globe className={`h-4 w-4 ${searchingNvd ? "animate-spin" : ""}`} />
          <span>{searchingNvd ? "Querying NVD..." : "Query Live NVD"}</span>
        </button>
      </div>

      {nvdStatus && (
        <div className="mb-4 rounded-lg border border-[#06B6D4]/30 bg-[#06B6D4]/10 px-4 py-2.5 text-xs text-[#06B6D4]">
          {nvdStatus}
        </div>
      )}

      {nvdResults && nvdResults.length > 0 && (
        <div className="mb-6 space-y-3">
          <h2 className="text-sm font-semibold text-[#06B6D4]">Live NIST NVD Results</h2>
          {nvdResults.map((c, idx) => (
            <div key={idx} className="gray-card p-4 border-[#06B6D4]/30 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-sm font-bold text-[#06B6D4]">{c.cve_id}</span>
                  <SeverityBadge severity={c.severity} />
                  <span className="font-mono text-xs text-slate-300">CVSS {c.cvss_score}</span>
                </div>
                <span className="text-xs text-slate-500">Published {c.published_date}</span>
              </div>
              <p className="text-xs text-slate-300">{c.description}</p>
            </div>
          ))}
        </div>
      )}

      {loading ? (
        <LoadingState label="Loading CVE intelligence catalog..." />
      ) : cves.length === 0 ? (
        <EmptyState title="No Matching CVEs" description="Try another product keyword or query the live NIST NVD API." />
      ) : (
        <div className="space-y-3">
          {cves.map((c) => (
            <div key={c.id} className="gray-card p-5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2.5">
                  <Database className="h-4 w-4 text-[#7C3AED]" />
                  <span className="font-mono text-sm font-bold text-white">{c.cve_id}</span>
                  <SeverityBadge severity={c.severity} />
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-200">
                    CVSS {c.cvss_score.toFixed(1)}
                  </span>
                  <span className="rounded bg-[#7C3AED]/15 px-2 py-0.5 text-xs text-[#C4B5FD]">
                    {c.affected_product} ({c.affected_versions})
                  </span>
                </div>
                <span className="text-xs text-slate-500">{c.published_date}</span>
              </div>
              <h3 className="text-sm font-semibold text-slate-100">{c.title}</h3>
              <p className="text-xs text-slate-400">{c.description}</p>
              <p className="text-xs text-slate-300">
                <strong className="text-[#00E599]">Remediation:</strong> {c.remediation}
              </p>
              {c.references?.length > 0 && (
                <div className="flex flex-wrap gap-3 pt-1">
                  {c.references.slice(0, 2).map((ref) => (
                    <a
                      key={ref}
                      href={ref}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] text-[#06B6D4] hover:underline"
                    >
                      <ExternalLink className="h-3 w-3" />
                      <span>{ref}</span>
                    </a>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
