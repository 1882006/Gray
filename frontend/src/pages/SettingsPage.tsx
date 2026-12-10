import React, { useEffect, useState } from "react";
import { Plug, Save, Shield } from "lucide-react";
import { api } from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { ErrorBanner, LoadingState, PageHeader } from "../components/UI";

export function SettingsPage() {
  const { user } = useAuth();
  const [data, setData] = useState<Record<string, any> | null>(null);
  const [rateLimit, setRateLimit] = useState(5);
  const [timeoutSec, setTimeoutSec] = useState(8);
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [concurrency, setConcurrency] = useState(4);
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .getSettings()
      .then((res) => {
        setData(res);
        const s = res.safety_defaults || {};
        setRateLimit(s.default_rate_limit_rps ?? 5);
        setTimeoutSec(s.default_request_timeout_sec ?? 8);
        setAllowPrivate(Boolean(s.allow_private_network_scans));
        setConcurrency(s.max_scan_concurrency ?? 4);
      })
      .catch((e) => setError(e.message));
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSavedMsg("");
    setSaving(true);
    try {
      await api.updateSafetySettings({
        default_rate_limit_rps: Number(rateLimit),
        default_request_timeout_sec: Number(timeoutSec),
        allow_private_network_scans: allowPrivate,
        require_authorization_reference: true,
        max_scan_concurrency: Number(concurrency),
      });
      setSavedMsg("Safety settings updated.");
    } catch (err: any) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  if (!data) return <LoadingState label="Loading platform settings..." />;

  return (
    <div>
      <PageHeader
        title="Platform Settings & Integrations"
        subtitle="Configure rate-limiting safety defaults, review backend worker telemetry, and inspect external scanner connectors."
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />
      {savedMsg && (
        <div className="mb-4 rounded-lg border border-[#00E599]/40 bg-[#00E599]/10 px-4 py-2.5 text-sm text-[#00E599]">
          {savedMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Safety Defaults */}
        <form onSubmit={handleSave} className="gray-card p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-[#00E599]" />
            <h2 className="text-base font-semibold text-white">Scan Safety & Rate-Limit Defaults</h2>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Default Rate Limit (req/s)</label>
              <input
                type="number"
                step="0.5"
                min="0.5"
                max="20"
                value={rateLimit}
                onChange={(e) => setRateLimit(Number(e.target.value))}
                disabled={user?.role !== "admin"}
                className="gray-input w-full"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Request Timeout (sec)</label>
              <input
                type="number"
                min="1"
                max="30"
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(Number(e.target.value))}
                disabled={user?.role !== "admin"}
                className="gray-input w-full"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Max Concurrent Scan Workers</label>
            <input
              type="number"
              min="1"
              max="16"
              value={concurrency}
              onChange={(e) => setConcurrency(Number(e.target.value))}
              disabled={user?.role !== "admin"}
              className="gray-input w-full"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={allowPrivate}
              onChange={(e) => setAllowPrivate(e.target.checked)}
              disabled={user?.role !== "admin"}
              className="accent-[#7C3AED]"
            />
            <span>Allow RFC1918 / private IP assessments (requires explicit authorization)</span>
          </label>

          {user?.role === "admin" && (
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-2 rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9]"
            >
              <Save className="h-4 w-4" />
              <span>{saving ? "Saving..." : "Save Defaults"}</span>
            </button>
          )}
        </form>

        {/* Runtime & External Integrations */}
        <div className="space-y-6">
          <div className="gray-card p-5 space-y-2 text-xs">
            <h2 className="text-base font-semibold text-white mb-2">Runtime Environment</h2>
            <div className="flex justify-between py-1 border-b border-slate-800">
              <span className="text-slate-400">Database Backend</span>
              <span className="font-mono text-[#00E599]">{data.environment?.database_backend}</span>
            </div>
            <div className="flex justify-between py-1 border-b border-slate-800">
              <span className="text-slate-400">Worker Mode</span>
              <span className="font-mono text-[#06B6D4]">{data.environment?.worker_mode}</span>
            </div>
            <div className="flex justify-between py-1">
              <span className="text-slate-400">Platform Version</span>
              <span className="font-mono text-white">v{data.environment?.version}</span>
            </div>
          </div>

          <div className="gray-card p-5 space-y-3">
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Plug className="h-4 w-4 text-[#06B6D4]" />
              <span>External Tool Connectors</span>
            </h2>
            {(data.integrations || []).map((intg: any) => (
              <div key={intg.name} className="rounded-lg bg-[#080B12] border border-slate-800 p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-white">{intg.name}</span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                      intg.configured ? "bg-[#00E599]/15 text-[#00E599]" : "bg-slate-800 text-slate-300"
                    }`}
                  >
                    {intg.status}
                  </span>
                </div>
                <p className="mt-1 text-slate-400">{intg.notes}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
