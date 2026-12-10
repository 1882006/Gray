import React, { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import type { Target } from "../types";
import { ErrorBanner, Modal } from "./UI";

export function TargetAuthModal({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: (target: Target) => void;
}) {
  const [name, setName] = useState("");
  const [targetValue, setTargetValue] = useState("");
  const [targetType, setTargetType] = useState<Target["target_type"]>("web_app");
  const [description, setDescription] = useState("");
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [authRef, setAuthRef] = useState("");
  const [authorizedBy, setAuthorizedBy] = useState("");
  const [rateLimitRps, setRateLimitRps] = useState(5);
  const [excludedPaths, setExcludedPaths] = useState("/logout,/admin/delete");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const created = await api.createTarget({
        name,
        target_value: targetValue,
        target_type: targetType,
        description,
        authorization_confirmed: authConfirmed,
        authorization_reference: authRef,
        authorized_by: authorizedBy,
        scope_rules: {
          allowed_domains: [],
          allowed_cidrs: [],
          excluded_paths: excludedPaths
            .split(",")
            .map((p) => p.trim())
            .filter(Boolean),
          rate_limit_rps: Number(rateLimitRps),
          allow_active_checks: true,
        },
      });
      setName("");
      setTargetValue("");
      setDescription("");
      setAuthConfirmed(false);
      setAuthRef("");
      onCreated(created);
      onClose();
    } catch (err: any) {
      setError(err.message || "Failed to register target");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} title="Register & Authorize Target">
      <ErrorBanner message={error} onDismiss={() => setError("")} />
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Target Name</label>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Corporate Portal"
              className="gray-input w-full"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Target Type</label>
            <select
              value={targetType}
              onChange={(e) => setTargetType(e.target.value as Target["target_type"])}
              className="gray-input w-full"
            >
              <option value="web_app">Web Application (URL)</option>
              <option value="domain">Domain / Hostname</option>
              <option value="ip_host">IP Host</option>
            </select>
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">Target URL / Domain / IP</label>
          <input
            required
            value={targetValue}
            onChange={(e) => setTargetValue(e.target.value)}
            placeholder="https://example.com or example.com"
            className="gray-input w-full font-mono"
          />
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">Scope Notes / Description</label>
          <textarea
            rows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Authorized engagement scope and environment details"
            className="gray-input w-full"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Max Rate Limit (req/s)</label>
            <input
              type="number"
              min={0.5}
              max={20}
              step={0.5}
              value={rateLimitRps}
              onChange={(e) => setRateLimitRps(Number(e.target.value))}
              className="gray-input w-full"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Excluded Paths (comma-separated)</label>
            <input
              value={excludedPaths}
              onChange={(e) => setExcludedPaths(e.target.value)}
              className="gray-input w-full font-mono"
            />
          </div>
        </div>

        <div className="rounded-lg border border-[#00E599]/30 bg-[#00E599]/5 p-4 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#00E599]">
            <ShieldCheck className="h-4 w-4" />
            <span>Explicit Authorization Gate</span>
          </div>
          <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={authConfirmed}
              onChange={(e) => setAuthConfirmed(e.target.checked)}
              className="mt-0.5 accent-[#00E599]"
            />
            <span>
              I confirm explicit written authorization to perform non-destructive security assessments against this target.
            </span>
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Authorization Reference / Ticket ID</label>
              <input
                value={authRef}
                onChange={(e) => setAuthRef(e.target.value)}
                placeholder="e.g. SEC-AUTH-2026-01"
                required={authConfirmed}
                className="gray-input w-full font-mono"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Authorized By</label>
              <input
                value={authorizedBy}
                onChange={(e) => setAuthorizedBy(e.target.value)}
                placeholder="System Owner / CISO"
                className="gray-input w-full"
              />
            </div>
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9] disabled:opacity-50"
          >
            {submitting ? "Saving..." : "Register Target"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
