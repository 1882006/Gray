import React, { useEffect, useState } from "react";
import { Shield, UserPlus } from "lucide-react";
import { api } from "../lib/api";
import type { AuditLogEntry, User, UserRole } from "../types";
import { ErrorBanner, LoadingState, PageHeader, StatusBadge } from "../components/UI";

export function UsersPage() {
  const [users, setUsers] = useState<User[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("analyst");
  const [error, setError] = useState("");

  const load = async () => {
    try {
      const [uList, logs] = await Promise.all([api.listUsers(), api.listAuditLogs()]);
      setUsers(uList);
      setAuditLogs(logs);
    } catch (err: any) {
      setError(err.message || "Admin access required");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      await api.createUser({ email, full_name: fullName, password, role });
      setEmail("");
      setFullName("");
      setPassword("");
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const toggleActive = async (u: User) => {
    setError("");
    try {
      await api.updateUser(u.id, { is_active: !u.is_active });
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const changeRole = async (u: User, newRole: UserRole) => {
    setError("");
    try {
      await api.updateUser(u.id, { role: newRole });
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  if (loading) return <LoadingState label="Loading operators & audit logs..." />;

  return (
    <div>
      <PageHeader
        title="User Management & Audit Trail"
        subtitle="Manage role-based access control (Admin, Analyst, Viewer) and review security audit logs."
      />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="gray-card p-5 mb-6">
        <h2 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
          <UserPlus className="h-4 w-4 text-[#06B6D4]" />
          <span>Create Operator Account</span>
        </h2>
        <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" className="gray-input" />
          <input required value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Full Name" className="gray-input" />
          <input required type="password" minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password (min 8 chars)" className="gray-input" />
          <select value={role} onChange={(e) => setRole(e.target.value as UserRole)} className="gray-input">
            <option value="analyst">Analyst</option>
            <option value="viewer">Viewer</option>
            <option value="admin">Admin</option>
          </select>
          <button type="submit" className="rounded-lg bg-[#7C3AED] px-4 py-2 text-sm font-semibold text-white hover:bg-[#6D28D9]">
            Create User
          </button>
        </form>
      </div>

      <div className="gray-card overflow-x-auto mb-8">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {users.map((u) => (
              <tr key={u.id}>
                <td className="px-4 py-3 font-medium text-white">{u.full_name}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-300">{u.email}</td>
                <td className="px-4 py-3">
                  <select
                    value={u.role}
                    onChange={(e) => changeRole(u, e.target.value as UserRole)}
                    className="gray-input py-1 text-xs"
                  >
                    <option value="admin">admin</option>
                    <option value="analyst">analyst</option>
                    <option value="viewer">viewer</option>
                  </select>
                </td>
                <td className="px-4 py-3">
                  <span className={`rounded-full px-2 py-0.5 text-xs ${u.is_active ? "bg-[#00E599]/15 text-[#00E599]" : "bg-red-500/15 text-red-400"}`}>
                    {u.is_active ? "Active" : "Disabled"}
                  </span>
                </td>
                <td className="px-4 py-3 text-right">
                  <button
                    onClick={() => toggleActive(u)}
                    className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    {u.is_active ? "Deactivate" : "Activate"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="gray-card p-5">
        <h2 className="text-base font-semibold text-white mb-3 flex items-center gap-2">
          <Shield className="h-4 w-4 text-[#00E599]" />
          <span>Security Audit Log</span>
        </h2>
        <div className="max-h-80 overflow-y-auto divide-y divide-slate-800/80 text-xs">
          {auditLogs.map((log) => (
            <div key={log.id} className="py-2 flex items-center justify-between gap-3">
              <div>
                <span className="font-mono text-[#06B6D4]">{log.action}</span>{" "}
                <span className="text-slate-400">by {log.actor_email}</span>{" "}
                <span className="text-slate-500">({log.resource_type} #{log.resource_id || "-"})</span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <StatusBadge status={log.status} />
                <span className="text-slate-500 font-mono">{new Date(log.created_at).toLocaleString()}</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
