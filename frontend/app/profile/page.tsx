"use client";

import React, { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, KeyRound, Save, ShieldCheck, User as UserIcon } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  SectionHeader,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { User } from "@/types";

export default function ProfilePage() {
  const { toast } = useToast();
  const meQuery = useQuery<User>({
    queryKey: ["auth-me"],
    queryFn: () => apiFetch("/api/auth/me"),
  });

  const [fullName, setFullName] = useState("");
  const [department, setDepartment] = useState("");
  const [profileMsg, setProfileMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [pwMsg, setPwMsg] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    if (!meQuery.data) return;
    setFullName(meQuery.data.full_name || "");
    setDepartment(meQuery.data.department || "");
  }, [meQuery.data]);

  const updateProfileMutation = useMutation({
    mutationFn: () =>
      apiFetch<User>("/api/auth/me", {
        method: "PUT",
        body: JSON.stringify({ full_name: fullName, department }),
      }),
    onSuccess: (updated) => {
      localStorage.setItem("agentshield_user", JSON.stringify(updated));
      setProfileMsg({ ok: true, text: "Profile metadata updated and audit logged." });
      toast({ title: "Profile updated", kind: "success" });
      meQuery.refetch();
    },
    onError: (err) => {
      setProfileMsg({ ok: false, text: (err as Error).message });
      toast({ title: "Profile update failed", description: (err as Error).message, kind: "error" });
    },
  });

  const changePasswordMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ status: string; message: string; access_token?: string }>("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      }),
    onSuccess: (res) => {
      if (res.access_token && typeof window !== "undefined") {
        localStorage.setItem("agentshield_token", res.access_token);
      }
      setCurrentPassword("");
      setNewPassword("");
      setPwMsg({ ok: true, text: res.message });
      toast({ title: "Password updated", kind: "success" });
    },
    onError: (err) => {
      setPwMsg({ ok: false, text: (err as Error).message });
      toast({ title: "Password update failed", description: (err as Error).message, kind: "error" });
    },
  });

  const user = meQuery.data;
  const permissions = Object.entries(user?.permissions || {});

  return (
    <AppShell
      title="User Profile"
      subtitle="Manage operator identity, inspect RBAC role permissions, and update account credentials"
    >
      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <SectionHeader
            title="Account Identity"
            description="Authenticated security operator metadata"
            actions={
              user && (
                <span className="rounded-md bg-[#C62828]/10 px-2.5 py-1 text-[11px] font-semibold uppercase text-[#C62828] dark:text-[#fca5a5]">
                  Role: {user.role}
                </span>
              )
            }
          />
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setProfileMsg(null);
              updateProfileMutation.mutate();
            }}
            className="space-y-4 p-5 text-xs"
          >
            <div>
              <label className="mb-1 block font-medium text-foreground">Email</label>
              <input
                type="email"
                value={user?.email || ""}
                disabled
                className="h-9 w-full rounded-md border border-border bg-surface-subtle/60 px-3 text-muted"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-foreground">Full Name</label>
              <input
                type="text"
                required
                minLength={2}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground focus:border-[#C62828] focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-foreground">Department</label>
              <input
                type="text"
                value={department}
                onChange={(e) => setDepartment(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground focus:border-[#C62828] focus:outline-none"
              />
            </div>
            {profileMsg && (
              <div
                className={`rounded-md border px-3 py-2 ${
                  profileMsg.ok
                    ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#15803d] dark:text-[#4ade80]"
                    : "border-[#DC2626]/30 bg-[#DC2626]/10 text-[#b91c1c] dark:text-[#f87171]"
                }`}
              >
                {profileMsg.text}
              </div>
            )}
            <Button type="submit" loading={updateProfileMutation.isPending}>
              <Save className="h-3.5 w-3.5" />
              Save Profile
            </Button>
          </form>
        </Card>

        <Card>
          <SectionHeader
            title="RBAC Permissions"
            description="Server-enforced capabilities assigned to your role"
          />
          <div className="p-5">
            {permissions.length === 0 ? (
              <p className="text-xs text-muted">Loading role permissions...</p>
            ) : (
              <div className="divide-y divide-border text-xs">
                {permissions.map(([key, enabled]) => (
                  <div key={key} className="flex items-center justify-between py-2.5">
                    <span className="flex items-center gap-2 font-mono text-foreground">
                      <ShieldCheck className="h-3.5 w-3.5 text-[#C62828]" />
                      {key}
                    </span>
                    <DecisionBadge decision={enabled ? "ALLOW" : "BLOCK"} />
                  </div>
                ))}
              </div>
            )}
          </div>
        </Card>

        <Card className="lg:col-span-2">
          <SectionHeader
            title="Change Account Password"
            description="Credentials are hashed server-side using PBKDF2/Argon2 password hashing"
          />
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setPwMsg(null);
              changePasswordMutation.mutate();
            }}
            className="grid gap-4 p-5 text-xs md:grid-cols-3"
          >
            <div>
              <label className="mb-1 block font-medium text-foreground">
                Current Password
              </label>
              <input
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground focus:border-[#C62828] focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-foreground">
                New Password (min 8 chars)
              </label>
              <input
                type="password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground focus:border-[#C62828] focus:outline-none"
              />
            </div>
            <div className="flex items-end">
              <Button type="submit" loading={changePasswordMutation.isPending}>
                <KeyRound className="h-3.5 w-3.5" />
                Update Password
              </Button>
            </div>
            {pwMsg && (
              <div
                className={`md:col-span-3 rounded-md border px-3 py-2 flex items-center gap-2 ${
                  pwMsg.ok
                    ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#15803d] dark:text-[#4ade80]"
                    : "border-[#DC2626]/30 bg-[#DC2626]/10 text-[#b91c1c] dark:text-[#f87171]"
                }`}
              >
                <CheckCircle2 className="h-4 w-4" />
                <span>{pwMsg.text}</span>
              </div>
            )}
          </form>
        </Card>
      </div>
    </AppShell>
  );
}
