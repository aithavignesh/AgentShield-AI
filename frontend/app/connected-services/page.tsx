"use client";

import React, { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Globe, Link2, Mail, RefreshCw, ShieldAlert, Unplug } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  ConfirmDialog,
  DecisionBadge,
  SectionHeader,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";

interface ConnectorStatusItem {
  provider: string;
  display_name: string;
  status: string;
  oauth_credentials_configured?: boolean;
  connected?: boolean;
  scopes: string[];
  read_only?: boolean;
  ssrf_protection?: string;
  last_synced_at?: string | null;
}

export default function ConnectedServicesPage() {
  const [urlInput, setUrlInput] = useState("https://example.com");
  const [statusMsg, setStatusMsg] = useState<{ ok: boolean; text: string } | null>(
    null
  );
  const [webResult, setWebResult] = useState<Record<string, unknown> | null>(null);
  const [disconnectTarget, setDisconnectTarget] = useState<string | null>(null);
  const { toast } = useToast();

  const statusQuery = useQuery<{
    items: ConnectorStatusItem[];
    oauth_configured: boolean;
  }>({
    queryKey: ["connectors-status"],
    queryFn: () => apiFetch("/api/v2/connectors/status"),
  });

  const googleConnectMutation = useMutation({
    mutationFn: (provider: "gmail" | "google_drive") =>
      apiFetch<{
        configured: boolean;
        authorization_url?: string;
        message?: string;
      }>("/api/v2/connectors/google/connect", {
        method: "POST",
        body: JSON.stringify({ provider }),
      }),
    onSuccess: (res) => {
      if (res.configured && res.authorization_url) {
        window.open(res.authorization_url, "_blank", "noopener,noreferrer");
      } else {
        setStatusMsg({
          ok: false,
          text:
            res.message ||
            "Google OAuth credentials not configured in .env; simulator remains active.",
        });
      }
    },
    onError: (err) => setStatusMsg({ ok: false, text: (err as Error).message }),
  });

  const disconnectMutation = useMutation({
    mutationFn: (provider: string) =>
      apiFetch(`/api/v2/connectors/${provider}/disconnect`, { method: "POST" }),
    onSuccess: () => {
      setStatusMsg({
        ok: true,
        text: "Connector disconnected and encrypted OAuth tokens wiped.",
      });
      setDisconnectTarget(null);
      statusQuery.refetch();
    },
  });

  const webFetchMutation = useMutation({
    mutationFn: (url: string) =>
      apiFetch<Record<string, unknown>>("/api/v2/connectors/web/fetch", {
        method: "POST",
        body: JSON.stringify({ url }),
      }),
    onSuccess: (res) => {
      setWebResult(res);
      setStatusMsg({
        ok: true,
        text: "External URL ingested as UNTRUSTED and scanned for prompt injections.",
      });
      statusQuery.refetch();
    },
    onError: (err) => {
      setWebResult(null);
      setStatusMsg({ ok: false, text: (err as Error).message });
    },
  });

  return (
    <AppShell
      title="Data Connectors"
      subtitle="Configure read-only Gmail, Google Drive OAuth 2.0, and SSRF-protected Web Content ingestion"
    >
      {statusMsg && (
        <div
          className={`mb-5 rounded-md border px-4 py-2.5 text-xs ${
            statusMsg.ok
              ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A] dark:text-[#4ade80]"
              : "border-[#DC8B27]/30 bg-[#DC8B27]/10 text-[#b86e14] dark:text-[#f5b041]"
          }`}
        >
          {statusMsg.text}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        {statusQuery.isLoading && (
          <Card className="p-5 text-xs text-muted md:col-span-2">
            Loading connector status...
          </Card>
        )}
        {statusQuery.isError && (
          <Card className="p-5 text-xs text-[#DC4545] dark:text-[#f87171] md:col-span-2">
            Failed to load connector status: {(statusQuery.error as Error).message}
          </Card>
        )}
        {statusQuery.data?.items?.map((item) => (
          <Card key={item.provider} className="p-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-md border border-border bg-surface-subtle text-[#C62828] dark:text-[#fca5a5]">
                  {item.provider === "gmail" ? (
                    <Mail className="h-4 w-4" />
                  ) : item.provider === "web_content" ? (
                    <Globe className="h-4 w-4" />
                  ) : (
                    <Link2 className="h-4 w-4" />
                  )}
                </div>
                <div>
                  <h2 className="text-sm font-semibold text-foreground">
                    {item.display_name}
                  </h2>
                  <p className="font-mono text-[11px] text-muted">
                    Scopes: {item.scopes.join(", ")}
                  </p>
                </div>
              </div>
              <DecisionBadge decision={item.status} />
            </div>

            <div className="mt-4 space-y-2 text-xs">
              {item.read_only && (
                <p className="text-[#16A34A] dark:text-[#4ade80]">
                  Least-Privilege: Read-only scope enforced by default.
                </p>
              )}
              {item.ssrf_protection && (
                <p className="text-muted">{item.ssrf_protection}</p>
              )}
              {(item.provider === "gmail" || item.provider === "google_drive") &&
                !item.oauth_credentials_configured && (
                  <div className="rounded-md border border-[#DC8B27]/30 bg-[#DC8B27]/10 p-3 text-[#b86e14] dark:text-[#f5b041]">
                    <p className="font-semibold">OAuth Credentials Required</p>
                    <p className="mt-1 text-[11px]">
                      Set <code>GOOGLE_CLIENT_ID</code> and{" "}
                      <code>GOOGLE_CLIENT_SECRET</code> in <code>.env</code> to
                      connect a live Google account. The functional simulator remains
                      active without credentials.
                    </p>
                  </div>
                )}
            </div>

            {(item.provider === "gmail" || item.provider === "google_drive") && (
              <div className="mt-4 flex flex-wrap gap-2 border-t border-border pt-4">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    googleConnectMutation.mutate(
                      item.provider as "gmail" | "google_drive"
                    )
                  }
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  {item.connected ? "Reconnect OAuth" : "Connect via OAuth 2.0"}
                </Button>
                {item.connected && (
                  <Button
                    variant="danger"
                    size="sm"
                    onClick={() => setDisconnectTarget(item.provider)}
                  >
                    <Unplug className="h-3.5 w-3.5" />
                    Disconnect
                  </Button>
                )}
              </div>
            )}
          </Card>
        ))}
      </div>

      <Card className="mt-5">
        <SectionHeader
          title="SSRF-Protected Web Content Fetch & Scanner"
          description="Fetches public pages, marks content UNTRUSTED, and blocks loopback/private/metadata IPs"
          actions={<ShieldAlert className="h-4 w-4 text-[#C62828]" />}
        />
        <div className="p-5">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setStatusMsg(null);
              webFetchMutation.mutate(urlInput);
            }}
            className="flex flex-wrap gap-2.5"
          >
            <input
              type="url"
              required
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com"
              className="h-9 flex-1 min-w-[260px] rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
            />
            <Button type="submit" size="sm" loading={webFetchMutation.isPending}>
              Fetch &amp; Scan URL
            </Button>
          </form>

          {webResult && (
            <pre className="mt-4 overflow-x-auto rounded-md border border-border bg-canvas p-4 font-mono text-[11px] text-foreground">
              {JSON.stringify(webResult, null, 2)}
            </pre>
          )}
        </div>
      </Card>

      <ConfirmDialog
        open={Boolean(disconnectTarget)}
        title={`Disconnect ${disconnectTarget}?`}
        description="Disconnecting wipes stored encrypted OAuth tokens and stops syncing external content."
        confirmLabel="Disconnect"
        variant="danger"
        loading={disconnectMutation.isPending}
        onCancel={() => setDisconnectTarget(null)}
        onConfirm={() => disconnectTarget && disconnectMutation.mutate(disconnectTarget)}
      />
    </AppShell>
  );
}
