import React, { useEffect, useState } from "react";
import { CalendarClock, FileTerminal, Plus, StopCircle, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import type { Scan, ScanLog, ScheduledScan, Target } from "../types";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  Modal,
  PageHeader,
  StatusBadge,
} from "../components/UI";
import { TargetAuthModal } from "../components/TargetAuthModal";

export function ScanHistoryPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [schedules, setSchedules] = useState<ScheduledScan[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [logs, setLogs] = useState<ScanLog[]>([]);
  const [showTargetModal, setShowTargetModal] = useState(false);
  const [schedName, setSchedName] = useState("");
  const [schedTargetId, setSchedTargetId] = useState(0);
  const [schedType, setSchedType] = useState("vulnerability");
  const [schedCron, setSchedCron] = useState("0 2 * * 1");
  const [error, setError] = useState("");

  const load = async () => {
    try {
      const [sList, tList, scList] = await Promise.all([
        api.listScans(),
        api.listTargets(),
        api.listSchedules(),
      ]);
      setScans(sList);
      setTargets(tList);
      setSchedules(scList);
      if (tList.length && !schedTargetId) {
        const auth = tList.find((t) => t.authorization_confirmed) || tList[0];
        setSchedTargetId(auth.id);
      }
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    const timer = setInterval(load, 4000);
    return () => clearInterval(timer);
  }, []);

  const openLogs = async (scan: Scan) => {
    setSelectedScan(scan);
    try {
      const logList = await api.getScanLogs(scan.id);
      setLogs(logList);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleCancel = async (id: number) => {
    try {
      await api.cancelScan(id);
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!schedTargetId) return;
    setError("");
    try {
      await api.createSchedule({
        name: schedName,
        target_id: schedTargetId,
        scan_type: schedType,
        profile: "standard_safe",
        cron_expression: schedCron,
      });
      setSchedName("");
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const targetName = (id: number) => targets.find((t) => t.id === id)?.name || `Target #${id}`;

  return (
    <div>
      <PageHeader
        title="Scan History & Scheduling"
        subtitle="Monitor real-time assessment progress, inspect detailed execution logs, cancel active jobs, and manage recurring schedules."
        actions={
          <button
            onClick={() => setShowTargetModal(true)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3.5 py-2 text-sm text-slate-200 hover:bg-slate-800"
          >
            <Plus className="h-4 w-4" />
            <span>Register Target</span>
          </button>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {loading ? (
        <LoadingState label="Loading scan queue & history..." />
      ) : scans.length === 0 ? (
        <EmptyState
          title="No Assessments Recorded"
          description="Launch a security assessment from Vulnerability Scanner or Network Assessment to track live execution here."
        />
      ) : (
        <div className="gray-card overflow-x-auto mb-8">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">ID</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">Module / Profile</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Progress</th>
                <th className="px-4 py-3">Stage</th>
                <th className="px-4 py-3 text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3 font-mono text-xs text-slate-400">#{s.id}</td>
                  <td className="px-4 py-3 font-medium text-white">{targetName(s.target_id)}</td>
                  <td className="px-4 py-3 text-xs text-slate-300">
                    <span className="capitalize">{s.scan_type.replace("_", " ")}</span>{" "}
                    <span className="text-slate-500">({s.profile})</span>
                  </td>
                  <td className="px-4 py-3"><StatusBadge status={s.status} /></td>
                  <td className="px-4 py-3 w-40">
                    <div className="flex items-center gap-2">
                      <div className="h-2 flex-1 rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className="h-full bg-gradient-to-r from-[#7C3AED] to-[#00E599] transition-all"
                          style={{ width: `${s.progress}%` }}
                        />
                      </div>
                      <span className="font-mono text-xs text-slate-300">{s.progress}%</span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">{s.current_stage}</td>
                  <td className="px-4 py-3 text-right space-x-2">
                    <button
                      onClick={() => openLogs(s)}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
                    >
                      <FileTerminal className="h-3.5 w-3.5 text-[#06B6D4]" />
                      <span>Logs</span>
                    </button>
                    {(s.status === "queued" || s.status === "running") && (
                      <button
                        onClick={() => handleCancel(s.id)}
                        className="inline-flex items-center gap-1 rounded border border-red-500/40 bg-red-500/10 px-2.5 py-1 text-xs text-red-300 hover:bg-red-500/20"
                      >
                        <StopCircle className="h-3.5 w-3.5" />
                        <span>Cancel</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Scan Scheduling */}
      <div className="gray-card p-5 space-y-4">
        <div className="flex items-center gap-2">
          <CalendarClock className="h-5 w-5 text-[#06B6D4]" />
          <h2 className="text-base font-semibold text-white">Scheduled Assessments</h2>
        </div>
        <form onSubmit={handleCreateSchedule} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
          <input
            required
            value={schedName}
            onChange={(e) => setSchedName(e.target.value)}
            placeholder="Schedule name (e.g. Weekly Audit)"
            className="gray-input"
          />
          <select value={schedTargetId} onChange={(e) => setSchedTargetId(Number(e.target.value))} className="gray-input">
            <option value={0}>Select target...</option>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>{t.name}</option>
            ))}
          </select>
          <select value={schedType} onChange={(e) => setSchedType(e.target.value)} className="gray-input">
            <option value="vulnerability">Vulnerability</option>
            <option value="recon">Reconnaissance</option>
            <option value="web_security">Web Security</option>
            <option value="full">Full Assessment</option>
          </select>
          <input
            required
            value={schedCron}
            onChange={(e) => setSchedCron(e.target.value)}
            placeholder="Cron (e.g. 0 2 * * 1)"
            className="gray-input font-mono"
          />
          <button type="submit" className="rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9]">
            Add Schedule
          </button>
        </form>

        {schedules.length > 0 && (
          <div className="divide-y divide-slate-800/80 pt-2">
            {schedules.map((sc) => (
              <div key={sc.id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                <div>
                  <p className="font-semibold text-white">{sc.name}</p>
                  <p className="text-slate-400">
                    {targetName(sc.target_id)} &bull; {sc.scan_type} &bull; <span className="font-mono text-[#06B6D4]">{sc.cron_expression}</span>
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => api.toggleSchedule(sc.id).then(load)}
                    className={`rounded px-2.5 py-1 border ${
                      sc.is_enabled
                        ? "border-[#00E599]/40 bg-[#00E599]/10 text-[#00E599]"
                        : "border-slate-700 text-slate-400"
                    }`}
                  >
                    {sc.is_enabled ? "Enabled" : "Paused"}
                  </button>
                  <button
                    onClick={() => api.deleteSchedule(sc.id).then(load)}
                    className="rounded p-1.5 text-slate-400 hover:text-red-400"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <Modal open={!!selectedScan} onClose={() => setSelectedScan(null)} title={`Execution Logs — Scan #${selectedScan?.id || ""}`}>
        <div className="max-h-96 overflow-y-auto space-y-1.5 font-mono text-xs">
          {logs.length === 0 ? (
            <p className="text-slate-400 py-4 text-center">No log entries recorded yet.</p>
          ) : (
            logs.map((l) => (
              <div key={l.id} className="rounded bg-[#080B12] border border-slate-800 p-2">
                <span className="text-slate-500">[{new Date(l.created_at).toLocaleTimeString()}]</span>{" "}
                <span
                  className={
                    l.level === "ERROR"
                      ? "text-red-400"
                      : l.level === "WARN"
                      ? "text-yellow-300"
                      : "text-[#00E599]"
                  }
                >
                  {l.level}
                </span>{" "}
                <span className="text-[#06B6D4]">({l.module})</span>{" "}
                <span className="text-slate-200">{l.message}</span>
              </div>
            ))
          )}
        </div>
      </Modal>

      <TargetAuthModal open={showTargetModal} onClose={() => setShowTargetModal(false)} onCreated={() => load()} />
    </div>
  );
}
