import React from "react";
import { AlertCircle, Loader2, ShieldAlert, X } from "lucide-react";

export function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    Critical: "bg-red-500/15 text-red-400 border-red-500/35",
    High: "bg-orange-500/15 text-orange-400 border-orange-500/35",
    Medium: "bg-yellow-500/15 text-yellow-300 border-yellow-500/35",
    Low: "bg-[#06B6D4]/15 text-[#06B6D4] border-[#06B6D4]/35",
    Info: "bg-slate-500/15 text-slate-300 border-slate-500/30",
  };
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
        styles[severity] || styles.Info
      }`}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    completed: "bg-[#00E599]/15 text-[#00E599] border-[#00E599]/35",
    running: "bg-[#06B6D4]/15 text-[#06B6D4] border-[#06B6D4]/35",
    queued: "bg-[#7C3AED]/15 text-[#C4B5FD] border-[#7C3AED]/35",
    failed: "bg-red-500/15 text-red-400 border-red-500/35",
    cancelled: "bg-slate-500/15 text-slate-400 border-slate-500/30",
    open: "bg-red-500/15 text-red-300 border-red-500/30",
    confirmed: "bg-orange-500/15 text-orange-300 border-orange-500/30",
    false_positive: "bg-slate-500/15 text-slate-400 border-slate-500/30",
    accepted_risk: "bg-yellow-500/15 text-yellow-300 border-yellow-500/30",
    remediated: "bg-[#00E599]/15 text-[#00E599] border-[#00E599]/35",
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium capitalize ${
        styles[status] || "bg-slate-700/40 text-slate-300 border-slate-600/40"
      }`}
    >
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function StatCard({
  label,
  value,
  sub,
  icon,
  accentColor = "#7C3AED",
}: {
  label: string;
  value: string | number;
  sub?: string;
  icon: React.ReactNode;
  accentColor?: string;
}) {
  return (
    <div className="gray-card p-5 relative overflow-hidden">
      <div
        className="absolute top-0 right-0 h-20 w-20 rounded-full blur-2xl opacity-15 pointer-events-none"
        style={{ backgroundColor: accentColor }}
      />
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
          <p className="mt-2 text-3xl font-bold tracking-tight text-white">{value}</p>
          {sub && <p className="mt-1 text-xs text-slate-400">{sub}</p>}
        </div>
        <div
          className="flex h-10 w-10 items-center justify-center rounded-lg border"
          style={{
            backgroundColor: `${accentColor}1A`,
            borderColor: `${accentColor}40`,
            color: accentColor,
          }}
        >
          {icon}
        </div>
      </div>
    </div>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
        <p className="mt-1 text-sm text-slate-400">{subtitle}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2.5">{actions}</div>}
    </div>
  );
}

export function LoadingState({ label = "Loading telemetry..." }: { label?: string }) {
  return (
    <div className="gray-card flex flex-col items-center justify-center py-16 text-slate-400">
      <Loader2 className="h-7 w-7 animate-spin text-[#7C3AED]" />
      <p className="mt-3 text-sm">{label}</p>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="gray-card flex flex-col items-center justify-center px-6 py-14 text-center">
      <div className="flex h-12 w-12 items-center justify-center rounded-full bg-[#7C3AED]/15 border border-[#7C3AED]/30 text-[#C4B5FD]">
        <ShieldAlert className="h-6 w-6" />
      </div>
      <h3 className="mt-4 text-base font-semibold text-white">{title}</h3>
      <p className="mt-1.5 max-w-md text-sm text-slate-400">{description}</p>
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function ErrorBanner({ message, onDismiss }: { message: string; onDismiss?: () => void }) {
  if (!message) return null;
  return (
    <div className="mb-4 flex items-center justify-between gap-3 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
      <div className="flex items-center gap-2.5">
        <AlertCircle className="h-4 w-4 shrink-0 text-red-400" />
        <span>{message}</span>
      </div>
      {onDismiss && (
        <button onClick={onDismiss} className="text-red-300 hover:text-white">
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}

export function Modal({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div className="gray-card w-full max-w-xl max-h-[90vh] overflow-y-auto p-6 shadow-2xl border-[#334155]">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-4">
          <h2 className="text-lg font-semibold text-white">{title}</h2>
          <button
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}
