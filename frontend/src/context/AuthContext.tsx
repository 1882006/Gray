import React, { createContext, useContext, useEffect, useState } from "react";
import { api, clearStoredTokens, getStoredTokens, setStoredTokens } from "../lib/api";
import type { User } from "../types";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  initialized: boolean;
  backendReachable: boolean;
  retryConnection: () => Promise<void>;
  login: (email: string, password: string) => Promise<void>;
  bootstrapAdmin: (email: string, fullName: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [initialized, setInitialized] = useState(true);
  const [backendReachable, setBackendReachable] = useState(true);

  const checkSession = async () => {
    setLoading(true);
    try {
      const status = await api.bootstrapStatus();
      setBackendReachable(true);
      setInitialized(status.initialized);
      const { access } = getStoredTokens();
      if (access && status.initialized) {
        const me = await api.me();
        setUser(me);
      }
    } catch (err: any) {
      if (err?.message?.includes("Failed to fetch") || err?.message?.includes("500") || err?.message?.includes("502")) {
        setBackendReachable(false);
      } else {
        setBackendReachable(true);
      }
      clearStoredTokens();
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    checkSession();
  }, []);

  const login = async (email: string, password: string) => {
    const res = await api.login(email, password);
    setStoredTokens(res.access_token, res.refresh_token);
    setUser(res.user);
    setInitialized(true);
    setBackendReachable(true);
  };

  const bootstrapAdmin = async (email: string, fullName: string, password: string) => {
    const res = await api.bootstrapAdmin({ email, full_name: fullName, password });
    setStoredTokens(res.access_token, res.refresh_token);
    setUser(res.user);
    setInitialized(true);
    setBackendReachable(true);
  };

  const logout = () => {
    clearStoredTokens();
    setUser(null);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        initialized,
        backendReachable,
        retryConnection: checkSession,
        login,
        bootstrapAdmin,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
