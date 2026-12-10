import { useEffect, useState } from "react";
import { Network, Plug, Shield, Upload } from "lucide-react";
import { api } from "../lib/api";
import type { Target } from "../types";
import { ErrorBanner, PageHeader, SeverityBadge } from "../components/UI";

const SAMPLE_FW_RULES = JSON.stringify(
  [
    {
      rule_id: "INGRESS-01",
      direction: "inbound",
      action: "allow",
      protocol: "tcp",
      source: "0.0.0.0/0",
      destination_port: "443",
      description: "Public HTTPS",
    },
    {
      rule_id: "INGRESS-02",
      direction: "inbound",
      action: "allow",
      protocol: "tcp",
      source: "0.0.0.0/0",
      destination_port: "5432",
      description: "Exposed PostgreSQL",
    },
    {
      rule_id: "INGRESS-03",
      direction: "inbound",
      action: "allow",
      protocol: "tcp",
      source: "10.10.0.0/16",
      destination_port: "22",
      description: "Bastion SSH",
    },
  ],
  null,
  2
);

export function NetworkAssessmentPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [selectedId, setSelectedId] = useState(0);
  const [connector, setConnector] = useState<Record<string, any> | null>(null);
  const [rulesJson, setRulesJson] = useState(SAMPLE_FW_RULES);
  const [fwResult, setFwResult] = useState<Record<string, any> | null>(null);
  const [nmapXml, setNmapXml] = useState("");
  const [nmapResult, setNmapResult] = useState<Record<string, any> | null>(null);
  const [attest, setAttest] = useState(false);
  const [scanNotice, setScanNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([api.listTargets(), api.getNetworkConnector()])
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

  const handleLaunchNetScan = async () => {
    if (!selectedId) return;
    setError("");
    setScanNotice("");
    try {
      const scan = await api.launchScan({
        target_id: selectedId,
        scan_type: "network",
        profile: "standard_safe",
        authorization_attestation: attest,
      });
      setScanNotice(`Network Assessment #${scan.id} queued. Open Scan History to monitor ports & logs.`);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleFirewallAudit = async () => {
    setError("");
    try {
      const parsed = JSON.parse(rulesJson);
      const res = await api.auditFirewall({
        target_id: selectedId || undefined,
        rules: parsed,
      });
      setFwResult(res);
    } catch (err: any) {
      setError(err.message || "Invalid JSON or firewall audit error");
    }
  };

  const handleNmapImport = async () => {
    if (!selectedId || !nmapXml.trim()) return;
    setError("");
    try {
      const res = await api.importNmapXml(selectedId, nmapXml);
      setNmapResult(res);
    } catch (err: any) {
      setError(err.message || "Nmap XML import failed");
    }
  };

  return (
    <div>
      <PageHeader
        title="Network Security Assessment"
        subtitle="Authorized port exposure checks, service inventory, firewall configuration auditing, and Nmap XML ingestion."
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />
      {scanNotice && (
        <div className="mb-4 rounded-lg border border-[#00E599]/40 bg-[#00E599]/10 px-4 py-3 text-sm text-[#00E599]">
          {scanNotice}
        </div>
      )}

      {connector && (
        <div className="gray-card p-4 mb-6 flex items-start gap-3 border-[#06B6D4]/30">
          <Plug className="h-5 w-5 text-[#06B6D4] mt-0.5 shrink-0" />
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-white">{connector.name}</span>
              <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] text-slate-300">
                {connector.status}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">{connector.notes}</p>
          </div>
        </div>
      )}

      {/* Authorized Port & Service Scan */}
      <div className="gray-card p-5 mb-6 space-y-3">
        <h2 className="text-base font-semibold text-white flex items-center gap-2">
          <Network className="h-4 w-4 text-[#7C3AED]" />
          <span>Authorized Port Exposure & Service Inventory Scan</span>
        </h2>
        <div className="flex flex-col md:flex-row gap-3 items-start md:items-center">
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(Number(e.target.value))}
            className="gray-input flex-1 w-full"
          >
            <option value={0}>Select authorized target...</option>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.target_value}) {t.authorization_confirmed ? "✓" : "⚠ Unverified"}
              </option>
            ))}
          </select>
          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} className="accent-[#00E599]" />
            <span>Confirm authorization</span>
          </label>
          <button
            onClick={handleLaunchNetScan}
            disabled={!selectedId || !attest}
            className="rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9] disabled:opacity-45"
          >
            Run Port Inspection
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Firewall Configuration Auditor */}
        <div className="gray-card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#00E599]" />
              <span>Firewall Configuration Reviewer</span>
            </h2>
            <button
              onClick={handleFirewallAudit}
              className="rounded-lg bg-[#06B6D4] px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-[#22D3EE]"
            >
              Audit Rules
            </button>
          </div>
          <p className="text-xs text-slate-400">
            Paste JSON firewall rules to evaluate ingress exposure on sensitive management/database ports.
          </p>
          <textarea
            rows={10}
            value={rulesJson}
            onChange={(e) => setRulesJson(e.target.value)}
            className="gray-input w-full font-mono text-xs"
          />
          {fwResult && (
            <div className="space-y-2 pt-2 border-t border-slate-800">
              <div className="flex gap-4 text-xs">
                <span className="text-slate-300">Rules Audited: <strong>{fwResult.total_rules}</strong></span>
                <span className="text-[#00E599]">Compliant: <strong>{fwResult.compliant_rules}</strong></span>
                <span className="text-orange-400">Issues: <strong>{fwResult.issues_found}</strong></span>
              </div>
              {fwResult.issues?.map((iss: any, idx: number) => (
                <div key={idx} className="rounded bg-[#080B12] border border-slate-800 p-3 text-xs space-y-1">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={iss.severity} />
                    <span className="font-semibold text-white">{iss.title}</span>
                  </div>
                  <p className="font-mono text-[11px] text-slate-400">{iss.evidence}</p>
                  <p className="text-slate-300">{iss.remediation}</p>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Nmap XML Importer */}
        <div className="gray-card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Upload className="h-4 w-4 text-[#7C3AED]" />
              <span>Import Nmap XML Inventory</span>
            </h2>
            <button
              onClick={handleNmapImport}
              disabled={!selectedId || !nmapXml.trim()}
              className="rounded-lg bg-[#7C3AED] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#6D28D9] disabled:opacity-45"
            >
              Import XML
            </button>
          </div>
          <p className="text-xs text-slate-400">
            Ingest authorized Nmap XML scan output (`nmap -oX`) directly into GRAY's Asset Discovery inventory.
          </p>
          <textarea
            rows={10}
            value={nmapXml}
            onChange={(e) => setNmapXml(e.target.value)}
            placeholder="<nmaprun>...</nmaprun>"
            className="gray-input w-full font-mono text-xs"
          />
          {nmapResult && (
            <div className="rounded bg-[#00E599]/10 border border-[#00E599]/30 p-3 text-xs text-[#00E599]">
              Successfully imported {nmapResult.host_count} host(s) into Asset Discovery.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
