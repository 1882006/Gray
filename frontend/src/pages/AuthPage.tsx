import React, { useState } from "react";
import { Lock, RefreshCw, ShieldCheck, WifiOff } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { GrayLogo } from "../components/GrayLogo";
import { ErrorBanner } from "../components/UI";

export function AuthPage() {
  const { initialized, backendReachable, retryConnection, login, bootstrapAdmin } = useAuth();
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      if (initialized) {
        await login(email, password);
      } else {
        await bootstrapAdmin(email, fullName, password);
      }
    } catch (err: any) {
      setError(err.message || "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#080B12] flex items-center justify-center p-4 relative overflow-hidden">
      <div className="absolute -top-40 -left-40 h-96 w-96 rounded-full bg-[#7C3AED]/15 blur-3xl pointer-events-none" />
      <div className="absolute -bottom-40 -right-40 h-96 w-96 rounded-full bg-[#06B6D4]/15 blur-3xl pointer-events-none" />

      <div className="gray-card w-full max-w-md p-8 relative z-10 border-slate-800 shadow-2xl">
        <div className="mb-6 flex justify-center">
          <GrayLogo />
        </div>

        {!backendReachable && (
          <div className="mb-5 rounded-lg border border-orange-500/40 bg-orange-500/10 p-3 text-xs text-orange-200 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-orange-300">
              <WifiOff className="h-4 w-4 shrink-0" />
              <span>Backend API Offline (http://127.0.0.1:8000)</span>
            </div>
            <p className="text-orange-200/80">
              Start the FastAPI backend server before signing in or initializing GRAY.
            </p>
            <button
              type="button"
              onClick={() => retryConnection()}
              className="inline-flex items-center gap-1.5 rounded bg-orange-500/20 px-2.5 py-1 text-xs font-medium text-orange-200 hover:bg-orange-500/30"
            >
              <RefreshCw className="h-3 w-3" />
              <span>Retry API Connection</span>
            </button>
          </div>
        )}

        <div className="mb-6 text-center">
          <h1 className="text-xl font-bold text-white">
            {initialized ? "Operator Sign In" : "Initialize GRAY Administrator"}
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            {initialized
              ? "Authorized security assessment & vulnerability management workspace"
              : "No operator accounts exist yet. Create the primary administrator account to open the dashboard."}
          </p>
        </div>

        <ErrorBanner message={error} onDismiss={() => setError("")} />

        <form onSubmit={handleSubmit} className="space-y-4">
          {!initialized && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
              <input
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Security Lead"
                className="gray-input w-full"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Email Address</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@gray.local"
              className="gray-input w-full"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
            <input
              type="password"
              required
              minLength={initialized ? 6 : 8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              className="gray-input w-full"
            />
          </div>

          <button
            type="submit"
            disabled={submitting || !backendReachable}
            className="w-full flex items-center justify-center gap-2 rounded-lg bg-[#7C3AED] hover:bg-[#6D28D9] py-2.5 text-sm font-semibold text-white transition-colors disabled:opacity-50"
          >
            <Lock className="h-4 w-4" />
            <span>
              {submitting
                ? "Authenticating..."
                : initialized
                ? "Sign In to GRAY"
                : "Create Admin & Open Dashboard"}
            </span>
          </button>
        </form>

        <div className="mt-6 rounded-lg border border-slate-800 bg-[#080B12] p-3 flex items-start gap-2.5 text-[11px] text-slate-400">
          <ShieldCheck className="h-4 w-4 shrink-0 text-[#00E599] mt-0.5" />
          <span>
            GRAY enforces explicit target authorization, rate-limited non-destructive checks, and full audit logging.
          </span>
        </div>
      </div>
    </div>
  );
}
