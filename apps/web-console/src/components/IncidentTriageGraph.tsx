"use client";

import React, { useState } from "react";
import { AlertTriangle, CheckCircle2, Database, GitBranch, Search, ShieldCheck, Webhook } from "lucide-react";
import type { GraphEdge, GraphNode, TriageResult } from "@/lib/api";

interface Props {
  dag: { nodes: GraphNode[]; edges: GraphEdge[] } | null;
  overrides: Array<Record<string, unknown>>;
  triageResult: TriageResult | null;
  sseEvents: Array<{ event: string; data: Record<string, unknown> }>;
  isStreaming: boolean;
  onRunTriage: (stagingId?: number) => void;
  onPrepareReplayApproval: (stagingId: number, webhookId: string) => void;
  stagingRows: Array<Record<string, unknown>>;
}

export function IncidentTriageGraph({
  dag,
  overrides,
  triageResult,
  sseEvents,
  isStreaming,
  onRunTriage,
  onPrepareReplayApproval,
  stagingRows,
}: Props) {
  const [selectedNodeId, setSelectedNodeId] = useState<string>("GRN_Ingestion");
  const nodes = triageResult?.process_lineage.graph.nodes || dag?.nodes || [];
  const edges = triageResult?.process_lineage.graph.edges || dag?.edges || [];
  const failedNode = triageResult?.process_lineage.failed_node || "GRN_Ingestion";

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || nodes[0];
  const activeOverrides = triageResult?.undocumented_overrides || overrides;
  const incidents = triageResult?.correlated_incidents || [];
  const failedRow = triageResult?.failed_staging;

  return (
    <div className="space-y-6" data-testid="incident-triage-panel">
      {/* NetworkX O2C DAG Visualization */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 shadow-lg">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-100">
              <GitBranch className="h-5 w-5 text-cyan-400" />
              Order-to-Cash Process Lineage DAG (NetworkX)
            </h2>
            <p className="text-xs text-slate-400">
              Click any O2C node to inspect foreign-key contracts, batch dependencies, and exception blast radius.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onRunTriage()}
            disabled={isStreaming}
            data-testid="run-triage-btn"
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
          >
            <Search className="h-4 w-4" />
            {isStreaming ? "Tracing via MCP..." : "Run Diagnostic Triage (SSE)"}
          </button>
        </div>

        {/* Horizontal DAG Flow */}
        <div className="overflow-x-auto pb-2">
          <div className="flex min-w-[820px] items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-[#0b101b] p-4">
            {nodes.map((node, idx) => {
              const isFailed = node.id === failedNode;
              const isSelected = node.id === selectedNodeId;
              const isUpstream = triageResult?.process_lineage.upstream_nodes.includes(node.id);
              const isDownstream = triageResult?.process_lineage.downstream_nodes.includes(node.id);

              return (
                <React.Fragment key={node.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedNodeId(node.id)}
                    data-testid={`dag-node-${node.id}`}
                    className={`flex min-w-[128px] flex-col items-start rounded-lg border p-3 text-left transition ${
                      isFailed
                        ? "border-rose-500/80 bg-rose-950/40 ring-2 ring-rose-500/30"
                        : isSelected
                          ? "border-cyan-400 bg-cyan-950/30"
                          : isUpstream
                            ? "border-amber-500/50 bg-amber-950/20"
                            : isDownstream
                              ? "border-indigo-500/50 bg-indigo-950/20"
                              : "border-slate-700 bg-slate-900/90 hover:border-slate-500"
                    }`}
                  >
                    <div className="mb-1 flex w-full items-center justify-between">
                      <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        {node.layer}
                      </span>
                      {isFailed ? (
                        <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
                      ) : (
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                      )}
                    </div>
                    <span className="text-xs font-semibold text-slate-100">{node.label}</span>
                    <span className="mt-1 truncate font-mono text-[10px] text-slate-400 max-w-[116px]">
                      {node.id}
                    </span>
                  </button>
                  {idx < nodes.length - 1 && (
                    <div className="flex flex-col items-center px-1 text-slate-500">
                      <span className="text-[10px] font-mono text-cyan-500/80">
                        {edges[idx]?.edge_type || "flow"}
                      </span>
                      <span className="text-sm font-bold text-slate-500">→</span>
                    </div>
                  )}
                </React.Fragment>
              );
            })}
          </div>
        </div>

        {/* Selected Node Details */}
        {selectedNode && (
          <div className="mt-4 grid gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-4 md:grid-cols-3">
            <div>
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Selected Node</div>
              <div className="mt-1 font-mono text-sm font-semibold text-cyan-300">{selectedNode.id}</div>
              <p className="mt-1 text-xs text-slate-300">{selectedNode.description}</p>
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Bound Artifact / Schema</div>
              <div className="mt-1 font-mono text-xs text-amber-300">{selectedNode.artifact}</div>
              <div className="mt-2 text-xs text-slate-400">
                Upstream:{" "}
                <span className="text-slate-200">
                  {edges
                    .filter((e) => e.target === selectedNode.id)
                    .map((e) => `${e.source} (${e.contract})`)
                    .join(", ") || "Root Node"}
                </span>
              </div>
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Expected Transition Invariant</div>
              <div className="mt-1 font-mono text-xs text-emerald-300">
                {edges.find((e) => e.target === selectedNode.id || e.source === selectedNode.id)
                  ?.expected_rule || "Deterministic O2C state invariant"}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Root Cause Trace & SSE Live Agent Stream */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* Left: Root Cause & Failed Payload (PII-scrubbed) */}
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-base font-semibold text-slate-100">
              <Webhook className="h-4 w-4 text-rose-400" />
              Diagnostic Root-Cause Trace
            </h3>
            {triageResult && (
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-950/50 px-2.5 py-0.5 text-xs text-emerald-300">
                <ShieldCheck className="h-3.5 w-3.5" />
                PII Redacted: {triageResult.total_pii_redactions}
              </span>
            )}
          </div>

          {triageResult ? (
            <div className="space-y-3">
              <div className="rounded-lg border border-rose-500/30 bg-rose-950/20 p-3 text-sm text-rose-100">
                {triageResult.root_cause_summary}
              </div>
              {failedRow && (
                <div className="rounded-lg border border-slate-800 bg-[#0b101b] p-3">
                  <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
                    <span>
                      Webhook: <strong className="text-slate-200">{String(failedRow.webhook_delivery_id)}</strong> |
                      Status: <strong className="text-rose-300">{String(failedRow.status)}</strong>
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        onPrepareReplayApproval(
                          Number(failedRow.staging_id || failedRow.id),
                          String(failedRow.webhook_delivery_id)
                        )
                      }
                      className="rounded border border-amber-500/50 bg-amber-950/40 px-2 py-0.5 text-[11px] text-amber-200 hover:bg-amber-900/50"
                    >
                      Prepare Replay Approval
                    </button>
                  </div>
                  <pre className="max-h-44 overflow-auto font-mono text-xs text-slate-300">
                    {JSON.stringify(failedRow, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              <p className="text-xs text-slate-400">
                Select an exception/dead-letter GRN staging row below or click Run Diagnostic Triage:
              </p>
              <div className="max-h-60 overflow-auto rounded-lg border border-slate-800 bg-[#0b101b]">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-900/80 text-slate-400">
                    <tr>
                      <th className="px-3 py-2">ID</th>
                      <th className="px-3 py-2">Delivery</th>
                      <th className="px-3 py-2">Qty</th>
                      <th className="px-3 py-2">Status</th>
                      <th className="px-3 py-2">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {stagingRows.slice(0, 8).map((row) => (
                      <tr key={String(row.staging_id)} className="hover:bg-slate-800/40">
                        <td className="px-3 py-2 font-mono">{String(row.staging_id)}</td>
                        <td className="px-3 py-2 font-mono text-cyan-300">
                          {String(row.webhook_delivery_id)}
                        </td>
                        <td className="px-3 py-2 font-mono">{String(row.qty)}</td>
                        <td className="px-3 py-2">
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                            {String(row.status)}
                          </span>
                        </td>
                        <td className="px-3 py-2">
                          <button
                            type="button"
                            onClick={() => onRunTriage(Number(row.staging_id))}
                            className="text-cyan-400 hover:underline"
                          >
                            Triage
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        {/* Right: SSE Live Agent Reasoning Stream */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-100">
            <Database className="h-4 w-4 text-cyan-400" />
            Live MCP Agent Stream (SSE)
          </h3>
          <div
            data-testid="triage-sse-log"
            className="h-64 space-y-2 overflow-auto rounded-lg border border-slate-800 bg-[#0b101b] p-3 font-mono text-xs"
          >
            {sseEvents.length === 0 ? (
              <div className="text-slate-500">
                Awaiting triage execution. Click &quot;Run Diagnostic Triage (SSE)&quot; to stream MCP tool calls...
              </div>
            ) : (
              sseEvents.map((ev, i) => (
                <div key={i} className="border-b border-slate-800/60 pb-1.5">
                  <span className="mr-2 rounded bg-cyan-950 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyan-300">
                    {ev.event}
                  </span>
                  <span className="text-slate-300">
                    {JSON.stringify(ev.data).slice(0, 260)}
                    {JSON.stringify(ev.data).length > 260 ? "..." : ""}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Undocumented Overrides & Correlated pgvector Incidents */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 text-base font-semibold text-amber-300">
            Detected Undocumented Overrides ({activeOverrides.length})
          </h3>
          <div className="max-h-64 space-y-2.5 overflow-auto">
            {activeOverrides.slice(0, 6).map((ov, i) => (
              <div
                key={i}
                className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs"
              >
                <div className="flex items-center justify-between font-mono text-[11px] text-amber-300">
                  <span>{String(ov.type || "OVERRIDE")}</span>
                  <span>{String(ov.dag_edge || "3PL_Webhook -> GRN_Ingestion")}</span>
                </div>
                <p className="mt-1 text-slate-200">{String(ov.summary)}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 text-base font-semibold text-indigo-300">
            Correlated Historical Incidents (pgvector HNSW)
          </h3>
          <div className="max-h-64 space-y-2.5 overflow-auto">
            {incidents.length === 0 ? (
              <p className="text-xs text-slate-400">
                Run Diagnostic Triage to correlate historical post-mortems via cosine similarity.
              </p>
            ) : (
              incidents.map((inc, i) => (
                <div
                  key={i}
                  className="rounded-lg border border-indigo-500/30 bg-indigo-950/20 p-3 text-xs"
                >
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="font-semibold text-indigo-300">
                      {String(inc.incident_id)} ({String(inc.service_node)})
                    </span>
                    <span className="text-emerald-300">
                      similarity: {String(inc.cosine_similarity)}
                    </span>
                  </div>
                  <div className="mt-1 font-medium text-slate-100">{String(inc.title)}</div>
                  <p className="mt-1 text-slate-300">{String(inc.summary)}</p>
                  <p className="mt-1 text-emerald-300/90">Resolution: {String(inc.resolution)}</p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
