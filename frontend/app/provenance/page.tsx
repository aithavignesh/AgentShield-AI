"use client";

import React, { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, GitBranch, ShieldAlert } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Card,
  EmptyState,
  RedactedText,
  SectionHeader,
  TrustBadge,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { ProvenanceGraph } from "@/types";

function ProvenanceExplorerContent() {
  const searchParams = useSearchParams();
  const initialSession = searchParams.get("session") || "";
  const [selectedSession, setSelectedSession] = useState(initialSession);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const sessionsQuery = useQuery<{
    items: Array<{ id: string; title: string; created_at: string }>;
  }>({
    queryKey: ["provenance-sessions"],
    queryFn: () => apiFetch("/api/agent/sessions?limit=30"),
  });

  useEffect(() => {
    if (!selectedSession && sessionsQuery.data?.items?.length) {
      setSelectedSession(sessionsQuery.data.items[0].id);
    }
  }, [selectedSession, sessionsQuery.data]);

  const graphQuery = useQuery<ProvenanceGraph>({
    queryKey: ["provenance-graph", selectedSession],
    queryFn: () => apiFetch(`/api/provenance/graph/${selectedSession}`),
    enabled: Boolean(selectedSession),
  });

  const nodes = graphQuery.data?.nodes || [];
  const edges = graphQuery.data?.edges || [];
  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || nodes[0];

  return (
    <AppShell
      title="Provenance Explorer"
      subtitle="Trace information lineage, untrusted taint propagation, and multi-stage transformation history"
      actions={
        <div className="flex items-center gap-2">
          <select
            value={selectedSession}
            onChange={(e) => {
              setSelectedSession(e.target.value);
              setSelectedNodeId(null);
            }}
            aria-label="Select session"
            className="h-9 min-w-[220px] rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          >
            {sessionsQuery.isLoading ? (
              <option value="">Loading sessions...</option>
            ) : !sessionsQuery.data?.items?.length ? (
              <option value="">No sessions recorded</option>
            ) : (
              sessionsQuery.data.items.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.title} ({s.id.slice(0, 8)})
                </option>
              ))
            )}
          </select>
        </div>
      }
    >
      <div className="grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <SectionHeader
            title="Information Lineage Flow"
            description={`${nodes.length} provenance node(s) · ${edges.length} derivation edge(s)`}
          />
          <div className="p-5">
            {sessionsQuery.isLoading || graphQuery.isLoading ? (
              <div className="py-10 text-center text-xs text-muted">
                Loading provenance lineage graph...
              </div>
            ) : nodes.length === 0 ? (
              <EmptyState
                icon={<GitBranch className="h-5 w-5" />}
                title="No provenance lineage recorded"
                description="Run a session in Playground, Attack Lab, or Gateway v2 to inspect data transformations."
              />
            ) : (
              <div className="space-y-3">
                {nodes.map((node) => {
                  const incoming = edges.filter((e) => e.target === node.id);
                  const isSelected = selectedNode?.id === node.id;
                  return (
                    <button
                      key={node.id}
                      type="button"
                      onClick={() => setSelectedNodeId(node.id)}
                      className={`w-full rounded-md border p-3.5 text-left transition-colors ${
                        isSelected
                          ? "border-[#C62828] bg-[#C62828]/5"
                          : "border-border bg-surface-subtle hover:border-border-strong"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#C62828] dark:text-[#fca5a5]">
                            {node.source_type}
                          </span>
                          <span className="text-xs font-semibold text-foreground">
                            {node.label}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <TrustBadge trust={node.trust_classification} />
                          <span className="rounded border border-border bg-surface px-1.5 py-0.5 text-[10px] text-muted">
                            {node.sensitivity_classification}
                          </span>
                          {node.taint_propagated && (
                            <span className="inline-flex items-center gap-1 rounded border border-[#DC4545]/30 bg-[#DC4545]/10 px-1.5 py-0.5 text-[10px] font-semibold text-[#DC4545] dark:text-[#f87171]">
                              <ShieldAlert className="h-3 w-3" />
                              TAINTED
                            </span>
                          )}
                        </div>
                      </div>

                      <p className="mt-2 line-clamp-2 text-xs text-muted">
                        <RedactedText text={node.content_preview} />
                      </p>

                      {incoming.length > 0 && (
                        <div className="mt-2 flex items-center gap-1 text-[11px] text-subtle">
                          <ArrowRight className="h-3 w-3 text-[#C62828]" />
                          Derived from {incoming.length} parent source(s)
                        </div>
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </Card>

        <Card className="h-fit">
          <SectionHeader title="Node Inspector" description="Source, trust, and transformation chain" />
          <div className="p-5">
            {selectedNode ? (
              <div className="space-y-3 text-xs">
                <div>
                  <span className="text-muted">Node ID</span>
                  <p className="font-mono text-[11px] text-foreground">
                    {selectedNode.id}
                  </p>
                </div>
                <div>
                  <span className="text-muted">Source Type</span>
                  <p className="font-mono text-[#C62828] dark:text-[#fca5a5]">
                    {selectedNode.source_type}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-muted">Trust:</span>
                  <TrustBadge trust={selectedNode.trust_classification} />
                </div>
                <div>
                  <span className="text-muted">Sensitivity:</span>{" "}
                  <span className="font-semibold text-foreground">
                    {selectedNode.sensitivity_classification}
                  </span>
                </div>
                {selectedNode.agent_id && (
                  <div>
                    <span className="text-muted">Agent Identity</span>
                    <p className="font-mono text-[11px] text-foreground">
                      {selectedNode.agent_id}
                    </p>
                  </div>
                )}
                {selectedNode.source_url && (
                  <div>
                    <span className="text-muted">Source URL</span>
                    <p className="truncate font-mono text-[11px] text-[#C62828] dark:text-[#fca5a5]">
                      {selectedNode.source_url}
                    </p>
                  </div>
                )}
                {selectedNode.processing_history &&
                  selectedNode.processing_history.length > 0 && (
                    <div className="rounded-md border border-border bg-surface-subtle p-3">
                      <span className="font-medium text-foreground">
                        Transformation History ({selectedNode.processing_history.length})
                      </span>
                      <ul className="mt-1.5 space-y-1 text-[11px] text-muted">
                        {selectedNode.processing_history.map((h, i) => (
                          <li key={i} className="font-mono">
                            {i + 1}. {h.stage} ({h.source_type} / {h.trust})
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                {selectedNode.untrusted_ancestors.length > 0 && (
                  <div className="rounded-md border border-[#DC4545]/30 bg-[#DC4545]/10 p-3">
                    <span className="font-semibold text-[#DC4545] dark:text-[#f87171]">
                      Untrusted Ancestor Trail
                    </span>
                    <ul className="mt-1 list-disc pl-4 text-[#DC4545] dark:text-[#fca5a5]">
                      {selectedNode.untrusted_ancestors.map((a, idx) => (
                        <li key={idx}>{a}</li>
                      ))}
                    </ul>
                  </div>
                )}
                <div>
                  <span className="text-muted">Content Snapshot</span>
                  <pre className="mt-1 whitespace-pre-wrap rounded-md border border-border bg-canvas p-3 font-mono text-[11px] text-foreground">
                    {selectedNode.content_preview}
                  </pre>
                </div>
              </div>
            ) : (
              <p className="text-xs text-muted">
                Select a node to inspect its lineage metadata.
              </p>
            )}
          </div>
        </Card>
      </div>
    </AppShell>
  );
}

export default function ProvenancePage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-canvas" />}>
      <ProvenanceExplorerContent />
    </Suspense>
  );
}
