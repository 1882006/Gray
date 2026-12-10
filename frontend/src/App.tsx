import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { SidebarLayout } from "./components/SidebarLayout";
import { LoadingState } from "./components/UI";
import { AuthPage } from "./pages/AuthPage";
import { DashboardPage } from "./pages/DashboardPage";
import { ReconPage } from "./pages/ReconPage";
import { AssetsPage } from "./pages/AssetsPage";
import { VulnerabilityScannerPage } from "./pages/VulnerabilityScannerPage";
import { WebSecurityPage } from "./pages/WebSecurityPage";
import { NetworkAssessmentPage } from "./pages/NetworkAssessmentPage";
import { CveIntelPage } from "./pages/CveIntelPage";
import { ScanHistoryPage } from "./pages/ScanHistoryPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { UsersPage } from "./pages/UsersPage";

class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { hasError: boolean; message: string }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: "" };
  }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error?.message || "Unexpected UI error" };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#080B12] flex items-center justify-center p-6">
          <div className="gray-card max-w-md w-full p-6 border-red-500/40 space-y-3">
            <h2 className="text-lg font-bold text-red-400">GRAY UI Render Error</h2>
            <p className="text-xs font-mono text-slate-300 break-all">{this.state.message}</p>
            <button
              onClick={() => window.location.reload()}
              className="rounded-lg bg-[#7C3AED] px-4 py-2 text-xs font-semibold text-white"
            >
              Reload Application
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function AppRoutes() {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen bg-[#080B12] flex items-center justify-center p-6">
        <div className="w-full max-w-sm">
          <LoadingState label="Initializing GRAY Platform..." />
        </div>
      </div>
    );
  }

  if (!user) {
    return <AuthPage />;
  }

  return (
    <SidebarLayout>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/recon" element={<ReconPage />} />
        <Route path="/assets" element={<AssetsPage />} />
        <Route path="/vulnerabilities" element={<VulnerabilityScannerPage />} />
        <Route path="/web-security" element={<WebSecurityPage />} />
        <Route path="/network" element={<NetworkAssessmentPage />} />
        <Route path="/cve" element={<CveIntelPage />} />
        <Route path="/scans" element={<ScanHistoryPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/users" element={user.role === "admin" ? <UsersPage /> : <Navigate to="/" replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </SidebarLayout>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <BrowserRouter>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </BrowserRouter>
    </ErrorBoundary>
  );
}
