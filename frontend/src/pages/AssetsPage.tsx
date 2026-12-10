import { useEffect, useState } from "react";
import { Search, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import type { Asset } from "../types";
import { EmptyState, ErrorBanner, LoadingState, Modal, PageHeader } from "../components/UI";

export function AssetsPage() {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [assetType, setAssetType] = useState("");
  const [selected, setSelected] = useState<Asset | null>(null);
  const [error, setError] = useState("");

  const load = async () => {
    setLoading(true);
    try {
      const data = await api.listAssets({
        search: search || undefined,
        asset_type: assetType || undefined,
      });
      setAssets(data);
    } catch (err: any) {
      setError(err.message || "Failed to load assets");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [assetType]);

  const handleDelete = async (id: number) => {
    try {
      await api.deleteAsset(id);
      setAssets((prev) => prev.filter((a) => a.id !== id));
      if (selected?.id === id) setSelected(null);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div>
      <PageHeader
        title="Asset Discovery & Inventory"
        subtitle="Centralized inventory of discovered domains, subdomains, IPs, open ports, and technology fingerprints."
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="gray-card p-4 mb-6 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
            placeholder="Filter assets by hostname or IP..."
            className="gray-input w-full pl-9"
          />
        </div>
        <select
          value={assetType}
          onChange={(e) => setAssetType(e.target.value)}
          className="gray-input sm:w-48"
        >
          <option value="">All Asset Types</option>
          <option value="web_endpoint">Web Endpoint</option>
          <option value="domain">Domain</option>
          <option value="subdomain">Subdomain</option>
          <option value="ip">IP Host</option>
        </select>
        <button
          onClick={load}
          className="rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-medium text-white hover:bg-[#6D28D9]"
        >
          Search
        </button>
      </div>

      {loading ? (
        <LoadingState label="Loading asset inventory..." />
      ) : assets.length === 0 ? (
        <EmptyState
          title="No Discovered Assets Yet"
          description="Run Reconnaissance or a Full Assessment on an authorized target to populate your asset inventory."
        />
      ) : (
        <div className="gray-card overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Asset</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">IP Address</th>
                <th className="px-4 py-3">Open Ports</th>
                <th className="px-4 py-3">Technologies</th>
                <th className="px-4 py-3">Risk Score</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {assets.map((a) => (
                <tr key={a.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3 font-mono text-white">
                    <button onClick={() => setSelected(a)} className="hover:text-[#06B6D4] text-left">
                      {a.value}
                    </button>
                  </td>
                  <td className="px-4 py-3">
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">{a.asset_type}</span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-400">{a.ip_address || "—"}</td>
                  <td className="px-4 py-3 font-mono text-xs text-[#06B6D4]">
                    {a.ports.length ? a.ports.map((p) => p.port).join(", ") : "—"}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {a.technologies.slice(0, 3).map((t) => (
                        <span key={t} className="rounded bg-[#7C3AED]/15 px-2 py-0.5 text-[11px] text-[#C4B5FD]">
                          {t}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`font-mono text-xs font-bold ${
                        a.risk_score >= 60 ? "text-red-400" : a.risk_score >= 25 ? "text-yellow-300" : "text-[#00E599]"
                      }`}
                    >
                      {a.risk_score.toFixed(0)}/100
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => handleDelete(a.id)}
                      className="rounded p-1.5 text-slate-400 hover:bg-red-500/10 hover:text-red-400"
                      title="Delete asset"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Modal open={!!selected} onClose={() => setSelected(null)} title={`Asset Details: ${selected?.value || ""}`}>
        {selected && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded bg-[#080B12] p-3 border border-slate-800">
                <span className="text-slate-400">Type:</span> <span className="text-white">{selected.asset_type}</span>
              </div>
              <div className="rounded bg-[#080B12] p-3 border border-slate-800">
                <span className="text-slate-400">IP:</span> <span className="font-mono text-white">{selected.ip_address || "N/A"}</span>
              </div>
            </div>
            <div>
              <h4 className="font-semibold text-slate-200 mb-1.5">Discovered Services / Ports</h4>
              {selected.ports.length === 0 ? (
                <p className="text-slate-500">No open ports recorded.</p>
              ) : (
                <div className="space-y-1 font-mono">
                  {selected.ports.map((p, idx) => (
                    <div key={idx} className="rounded bg-[#080B12] p-2 border border-slate-800">
                      {p.port}/{p.protocol} — {p.service} {p.product} {p.version} {p.banner}
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div>
              <h4 className="font-semibold text-slate-200 mb-1.5">Metadata Snapshot</h4>
              <pre className="max-h-60 overflow-auto rounded bg-[#080B12] p-3 border border-slate-800 text-[11px] text-slate-300">
                {JSON.stringify(selected.metadata_json, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
