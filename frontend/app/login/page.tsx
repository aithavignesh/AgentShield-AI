"use client";

import React, { Suspense, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowLeft, KeyRound, RefreshCw } from "lucide-react";
import {
  apiFetch,
  BackendHealthStatus,
  pingBackendHealth,
  setAuthSession,
} from "@/services/api";
import { AgentShieldLogo } from "@/components/ui/AgentShieldLogo";
import { AuthResponse } from "@/types";
import { Button, Card } from "@/components/ui/primitives";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [mode, setMode] = useState<"login" | "register">(
    searchParams.get("mode") === "register" ? "register" : "login"
  );
  const [email, setEmail] = useState("admin@agentshield.local");
  const [password, setPassword] = useState("AdminShield123!");
  const [fullName, setFullName] = useState("");
  const [department, setDepartment] = useState("AI Security Engineering");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [health, setHealth] = useState<BackendHealthStatus | null>(null);

  React.useEffect(() => {
    pingBackendHealth(4000).then(setHealth);
  }, []);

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
          : { email, password, full_name: fullName, department };
      const res = await apiFetch<AuthResponse>(endpoint, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setAuthSession(res.access_token, res.user);
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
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
    <div className="flex min-h-screen flex-col items-center justify-center bg-canvas px-4 py-12">
      <div className="w-full max-w-sm">
        <Link
          href="/"
          className="mb-5 inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-foreground"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Overview
        </Link>

        <Card className="p-6">
          <div className="flex items-center justify-between gap-2">
            <AgentShieldLogo
              size="md"
              subtitle={
                mode === "login"
                  ? "Sign in to the Security Console"
                  : "Create an Analyst Account"
              }
            />
            {health && (
              <button
                type="button"
                onClick={() => pingBackendHealth(4000).then(setHealth)}
                title={`API: ${health.apiUrl}`}
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-medium ${
                  health.healthy
                    ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A] dark:text-[#4ade80]"
                    : "border-[#DC2626]/30 bg-[#DC2626]/10 text-[#DC2626] dark:text-[#f87171]"
                }`}
              >
                <RefreshCw className="h-2.5 w-2.5" />
                {health.healthy ? `${health.latencyMs}ms` : "API Offline"}
              </button>
            )}
          </div>

          <div className="mt-5 grid grid-cols-2 gap-1 rounded-md border border-border bg-surface-subtle p-1">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError(null);
              }}
              className={`h-7 rounded text-xs font-medium transition-colors ${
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
              className={`h-7 rounded text-xs font-medium transition-colors ${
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
                  <label className="mb-1 block text-xs font-medium text-foreground">
                    Full Name
                  </label>
                  <input
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#2563EB] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-foreground">
                    Department
                  </label>
                  <input
                    type="text"
                    value={department}
                    onChange={(e) => setDepartment(e.target.value)}
                    className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#2563EB] focus:outline-none"
                  />
                </div>
              </>
            )}

            <div>
              <label className="mb-1 block text-xs font-medium text-foreground">
                Email Address
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@agentshield.local"
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#2563EB] focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-foreground">
                Password
              </label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#2563EB] focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-md border border-[#DC4545]/30 bg-[#DC4545]/10 px-3 py-2 text-xs text-[#DC4545] dark:text-[#f87171]">
                {error}
              </div>
            )}

            <Button type="submit" loading={loading} className="w-full">
              <KeyRound className="h-3.5 w-3.5" />
              {loading
                ? "Authenticating..."
                : mode === "login"
                  ? "Sign In"
                  : "Create Account"}
            </Button>
          </form>

          <div className="mt-5 border-t border-border pt-4">
            <p className="mb-2 text-[11px] font-medium uppercase tracking-wider text-subtle">
              Demo Credentials
            </p>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() =>
                  fillDemoAccount("admin@agentshield.local", "AdminShield123!")
                }
                className="rounded-md border border-border bg-surface-subtle p-2 text-left text-[11px] hover:border-[#2563EB]/50"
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
                className="rounded-md border border-border bg-surface-subtle p-2 text-left text-[11px] hover:border-[#2563EB]/50"
              >
                <span className="block font-semibold text-foreground">
                  SOC Analyst
                </span>
                <span className="text-muted">Monitoring &amp; approvals</span>
              </button>
            </div>
          </div>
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
