"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowLeft, KeyRound, Moon, RefreshCw, Sun } from "lucide-react";
import {
  apiFetch,
  BackendHealthStatus,
  pingBackendHealth,
  setAuthSession,
} from "@/services/api";
import { AgentShieldLogo } from "@/components/ui/AgentShieldLogo";
import { Button, Card } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/ToastProvider";
import { AuthResponse } from "@/types";

function LoginForm() {
  const showDemoDefaults = process.env.NEXT_PUBLIC_APP_ENV !== "production";
  const router = useRouter();
  const searchParams = useSearchParams();
  const { toast } = useToast();
  const [mode, setMode] = useState<"login" | "register">(
    searchParams.get("mode") === "register" ? "register" : "login"
  );
  const [email, setEmail] = useState(showDemoDefaults ? "admin@agentshield.local" : "");
  const [password, setPassword] = useState(showDemoDefaults ? "AdminShield123!" : "");
  const [fullName, setFullName] = useState("");
  const [department, setDepartment] = useState("AI Security Engineering");
  const [organizationName, setOrganizationName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [dark, setDark] = useState(false);
  const [health, setHealth] = useState<BackendHealthStatus | null>(null);

  useEffect(() => {
    const savedTheme = localStorage.getItem("agentshield_theme");
    if (savedTheme === "dark") {
      document.documentElement.classList.add("dark");
      setDark(true);
    } else {
      document.documentElement.classList.remove("dark");
      setDark(false);
    }
    pingBackendHealth(4500).then(setHealth);
  }, []);

  const toggleTheme = () => {
    const next = !dark;
    setDark(next);
    if (next) {
      document.documentElement.classList.add("dark");
      localStorage.setItem("agentshield_theme", "dark");
    } else {
      document.documentElement.classList.remove("dark");
      localStorage.setItem("agentshield_theme", "light");
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const endpoint =
        mode === "login" ? "/api/auth/login" : "/api/auth/register";
      const body =
        mode === "login"
          ? { email, password }
          : {
              email,
              password,
              full_name: fullName,
              department,
              ...(organizationName.trim() ? { organization_name: organizationName.trim() } : {}),
            };
      const res = await apiFetch<AuthResponse>(endpoint, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setAuthSession(res.access_token, res.user);
      toast({
        kind: "success",
        title: mode === "login" ? "Signed in" : "Account created",
        description: `Welcome back, ${res.user.full_name}`,
      });
      router.push("/dashboard");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Authentication failed.";
      setError(msg);
      toast({ kind: "error", title: "Authentication Error", description: msg });
    } finally {
      setLoading(false);
    }
  };

  const fillDemoAccount = (demoEmail: string, demoPass: string) => {
    setMode("login");
    setEmail(demoEmail);
    setPassword(demoPass);
    setError(null);
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-canvas px-4 py-12 text-foreground">
      <div className="w-full max-w-md">
        <div className="mb-5 flex items-center justify-between">
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-foreground"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Home
          </Link>
          <button
            type="button"
            onClick={toggleTheme}
            aria-label="Toggle color theme"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-surface text-muted hover:text-foreground"
          >
            {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
          </button>
        </div>

        <Card className="rounded-2xl p-6 sm:p-7">
          <div className="flex items-center justify-between gap-2">
            <AgentShieldLogo
              size="md"
              subtitle={
                mode === "login"
                  ? "Sign in to Security Console"
                  : "Register Analyst Account"
              }
            />
            {health && (
              <button
                type="button"
                onClick={() => pingBackendHealth(4500).then(setHealth)}
                title={`API: ${health.apiUrl}`}
                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                  health.healthy
                    ? "border-[#15803D]/25 bg-[#F0FDF4] text-[#15803D] dark:bg-[#15803D]/15 dark:text-[#4ade80]"
                    : "border-[#FECACA] bg-[#FEF2F2] text-[#C62828] dark:bg-[#C62828]/15 dark:text-[#fca5a5]"
                }`}
              >
                <RefreshCw className="h-2.5 w-2.5" />
                {health.healthy ? `${health.latencyMs}ms` : "API Offline"}
              </button>
            )}
          </div>

          <div className="mt-5 grid grid-cols-2 gap-1 rounded-lg border border-border bg-surface-subtle p-1">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError(null);
              }}
              className={`h-8 rounded-md text-xs font-semibold transition-colors ${
                mode === "login"
                  ? "bg-surface text-foreground shadow-sm"
                  : "text-muted hover:text-foreground"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("register");
                setEmail("");
                setPassword("");
                setError(null);
              }}
              className={`h-8 rounded-md text-xs font-semibold transition-colors ${
                mode === "register"
                  ? "bg-surface text-foreground shadow-sm"
                  : "text-muted hover:text-foreground"
              }`}
            >
              Register
            </button>
          </div>

          <form onSubmit={handleSubmit} className="mt-5 space-y-3.5">
            {mode === "register" && (
              <>
                <div>
                  <label className="mb-1 block text-xs font-semibold text-foreground">
                    Full Name
                  </label>
                  <input
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="h-9 w-full rounded-lg border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-semibold text-foreground">
                    Department
                  </label>
                  <input
                    type="text"
                    value={department}
                    onChange={(e) => setDepartment(e.target.value)}
                    className="h-9 w-full rounded-lg border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-semibold text-foreground">
                    Organization Name <span className="font-normal text-muted">(optional — isolated tenant)</span>
                  </label>
                  <input
                    type="text"
                    value={organizationName}
                    onChange={(e) => setOrganizationName(e.target.value)}
                    placeholder="Leave blank for default workspace, or enter company name"
                    className="h-9 w-full rounded-lg border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
                  />
                </div>
              </>
            )}

            <div>
              <label className="mb-1 block text-xs font-semibold text-foreground">
                Email Address
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@agentshield.local"
                className="h-9 w-full rounded-lg border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-semibold text-foreground">
                Password
              </label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="h-9 w-full rounded-lg border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-xs text-[#C62828] dark:border-[#EF4444]/30 dark:bg-[#C62828]/15 dark:text-[#fca5a5]">
                {error}
              </div>
            )}

            <Button type="submit" loading={loading} className="w-full h-10 rounded-xl">
              <KeyRound className="h-3.5 w-3.5" />
              {loading
                ? "Authenticating..."
                : mode === "login"
                  ? "Sign In"
                  : "Create Account"}
            </Button>
          </form>

          {showDemoDefaults && (
            <div className="mt-6 border-t border-border pt-4">
              <p className="mb-2 text-[10px] font-bold uppercase tracking-[0.14em] text-subtle">
                Demo Credentials
              </p>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() =>
                    fillDemoAccount("admin@agentshield.local", "AdminShield123!")
                  }
                  className="rounded-lg border border-border bg-surface-subtle p-2.5 text-left text-[11px] transition-colors hover:border-[#C62828]/50"
                >
                  <span className="block font-semibold text-foreground">
                    SecOps Admin
                  </span>
                  <span className="text-muted">Full policy &amp; gateway</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    fillDemoAccount("analyst@agentshield.local", "AnalystShield123!")
                  }
                  className="rounded-lg border border-border bg-surface-subtle p-2.5 text-left text-[11px] transition-colors hover:border-[#C62828]/50"
                >
                  <span className="block font-semibold text-foreground">
                    SOC Analyst
                  </span>
                  <span className="text-muted">Monitoring &amp; approvals</span>
                </button>
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-canvas" />}>
      <LoginForm />
    </Suspense>
  );
}
