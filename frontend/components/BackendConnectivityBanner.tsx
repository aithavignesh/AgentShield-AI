"use client";

import React, { useState } from "react";
import { AlertTriangle, RefreshCw, Settings2 } from "lucide-react";
import { BackendHealthStatus, getApiBase, setApiBaseOverride } from "@/services/api";

export function BackendConnectivityBanner({
  health,
  checking,
  onRetry,
}: {
  health: BackendHealthStatus | null;
  checking: boolean;
  onRetry: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [draftUrl, setDraftUrl] = useState(() => getApiBase());

  if (!health || health.healthy) {
    return null;
  }

  return (
    <div
      role="alert"
      className="border-b border-[#DC2626]/30 bg-[#DC2626]/10 px-4 py-2.5 text-xs text-[#b91c1c] dark:text-[#fca5a5] lg:px-6"
    >
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2.5">
          <AlertTriangle className="h-4 w-4 shrink-0 text-[#DC2626] dark:text-[#f87171]" />
          <div className="min-w-0">
            <p className="font-semibold">
              Backend API Unreachable ({health.apiUrl})
            </p>
            <p className="truncate text-[11px] opacity-90">
              {health.error || "Verify FastAPI is listening on port 8000 and CORS allows this browser origin."}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {editing ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setApiBaseOverride(draftUrl);
                setEditing(false);
                onRetry();
              }}
              className="flex items-center gap-1.5"
            >
              <input
                type="url"
                value={draftUrl}
                onChange={(e) => setDraftUrl(e.target.value)}
                placeholder="http://localhost:8000"
                className="h-7 w-56 rounded border border-[#DC2626]/40 bg-surface px-2 font-mono text-[11px] text-foreground focus:outline-none"
              />
              <button
                type="submit"
                className="h-7 rounded bg-[#356DF3] px-2.5 text-[11px] font-medium text-white hover:bg-[#2959d1]"
              >
                Save & Retry
              </button>
              <button
                type="button"
                onClick={() => {
                  setApiBaseOverride(null);
                  setDraftUrl(getApiBase());
                  setEditing(false);
                  onRetry();
                }}
                className="h-7 rounded border border-border bg-surface px-2 text-[11px] text-muted hover:text-foreground"
              >
                Auto
              </button>
            </form>
          ) : (
            <button
              type="button"
              onClick={() => {
                setDraftUrl(getApiBase());
                setEditing(true);
              }}
              className="inline-flex h-7 items-center gap-1 rounded border border-[#DC2626]/30 bg-surface px-2.5 text-[11px] font-medium text-foreground hover:bg-surface-subtle"
            >
              <Settings2 className="h-3 w-3" />
              Change API URL
            </button>
          )}
          <button
            type="button"
            disabled={checking}
            onClick={onRetry}
            className="inline-flex h-7 items-center gap-1 rounded bg-[#DC2626] px-2.5 text-[11px] font-medium text-white hover:bg-[#b91c1c] disabled:opacity-60"
          >
            <RefreshCw className={`h-3 w-3 ${checking ? "animate-spin" : ""}`} />
            Retry
          </button>
        </div>
      </div>
    </div>
  );
}
