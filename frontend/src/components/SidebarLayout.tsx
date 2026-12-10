import React, { useState } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  Bug,
  Database,
  FileText,
  Globe,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Radar,
  Server,
  Settings,
  Shield,
  Users,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { GrayLogo } from "./GrayLogo";

const NAV_GROUPS = [
  {
    label: "Command Center",
    items: [
      { to: "/", label: "Overview Dashboard", icon: LayoutDashboard },
      { to: "/recon", label: "Reconnaissance", icon: Radar },
      { to: "/assets", label: "Asset Discovery", icon: Server },
    ],
  },
  {
    label: "Assessments",
    items: [
      { to: "/vulnerabilities", label: "Vulnerability Scanner", icon: Bug },
      { to: "/web-security", label: "Web Security", icon: Globe },
      { to: "/network", label: "Network Assessment", icon: Network },
      { to: "/cve", label: "CVE Intelligence", icon: Database },
    ],
  },
  {
    label: "Operations & Governance",
    items: [
      { to: "/scans", label: "Scan History", icon: History },
      { to: "/reports", label: "Vulnerability Reports", icon: FileText },
      { to: "/settings", label: "Settings", icon: Settings },
      { to: "/users", label: "User Management", icon: Users, adminOnly: true },
    ],
  },
];

export function SidebarLayout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  const navContent = (
    <div className="flex h-full flex-col justify-between p-4">
      <div>
        <div className="mb-6 flex items-center justify-between px-1">
          <GrayLogo />
          <button
            onClick={() => setMobileOpen(false)}
            className="lg:hidden rounded p-1 text-slate-400 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="space-y-5">
          {NAV_GROUPS.map((group) => {
            const visibleItems = group.items.filter(
              (item) => !item.adminOnly || user?.role === "admin"
            );
            if (!visibleItems.length) return null;
            return (
              <div key={group.label}>
                <p className="mb-1.5 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  {group.label}
                </p>
                <div className="space-y-0.5">
                  {visibleItems.map((item) => {
                    const Icon = item.icon;
                    return (
                      <NavLink
                        key={item.to}
                        to={item.to}
                        end={item.to === "/"}
                        onClick={() => setMobileOpen(false)}
                        className={({ isActive }) =>
                          `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                            isActive
                              ? "bg-[#7C3AED]/20 text-white border border-[#7C3AED]/40 shadow-[0_0_12px_rgba(124,58,237,0.18)]"
                              : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent"
                          }`
                        }
                      >
                        <Icon className="h-4 w-4 shrink-0 text-[#06B6D4]" />
                        <span>{item.label}</span>
                      </NavLink>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </nav>
      </div>

      <div className="mt-6 border-t border-slate-800/80 pt-4">
        <div className="rounded-lg bg-[#080B12] border border-slate-800 p-3 mb-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-white truncate">{user?.full_name}</span>
            <span className="rounded bg-[#00E599]/15 px-1.5 py-0.5 text-[10px] font-mono uppercase text-[#00E599]">
              {user?.role}
            </span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-400 truncate">{user?.email}</p>
        </div>
        <button
          onClick={logout}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-red-500/10 hover:text-red-300 hover:border-red-500/30 transition-colors"
        >
          <LogOut className="h-3.5 w-3.5" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#080B12] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 border-r border-slate-800/80 bg-[#0B0F1A] sticky top-0 h-screen overflow-y-auto">
        {navContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-64 bg-[#0B0F1A] border-r border-slate-800 h-full overflow-y-auto">
            {navContent}
          </div>
          <div className="flex-1 bg-black/60" onClick={() => setMobileOpen(false)} />
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between border-b border-slate-800/80 bg-[#080B12]/90 backdrop-blur-md px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden rounded-lg border border-slate-800 p-1.5 text-slate-300 hover:bg-slate-800"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Shield className="h-3.5 w-3.5 text-[#00E599]" />
              <span>Authorized Non-Destructive Mode</span>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
            <Activity className="h-3.5 w-3.5 text-[#06B6D4] animate-pulse" />
            <span>API Connected</span>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
