"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Activity, AlertOctagon, RefreshCw, ShieldCheck, Webhook } from "lucide-react";
import {
  API_BASE,
  api,
  type ActionLedgerEntry,
  type ApprovalBundle,
  type AuditLogEntry,
  type GraphEdge,
  type GraphNode,
  type OverviewStats,
  type RefactorResult,
  type TriageResult,
} from "@/lib/api";
import { AuditAndLedgerPanel } from "@/components/AuditAndLedgerPanel";
import { DiffEquivalenceViewer } from "@/components/DiffEquivalenceViewer";
import { HmacApprovalGate } from "@/components/HmacApprovalGate";
import { IncidentTriageGraph } from "@/components/IncidentTriageGraph";

type TabId = "triage" | "diff" | "approval" | "audit";

export default function ControlPlanePage() {
  const [activeTab, setActiveTab] = useState<TabId>("triage");
  const [overview, setOverview] = useState<OverviewStats | null>(null);
  const [dag, setDag] = useState<{ nodes: GraphNode[]; edges: GraphEdge[] } | null>(null);
  const [overrides, setOverrides] = useState<Array<Record<string, unknown>>>([]);
  const [stagingRows, setStagingRows] = useState<Array<Record<string, unknown>>>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [approvalHistory, setApprovalHistory] = useState<ActionLedgerEntry[]>([]);
  const [ledgerData, setLedgerData] = useState<{
    ledger: Array<Record<string, unknown>>;
    invoices: Array<Record<string, unknown>>;
    journals: Array<Record<string, unknown>>;
  } | null>(null);

  const [triageResult, setTriageResult] = useState<TriageResult | null>(null);
  const [triageSseEvents, setTriageSseEvents] = useState<
    Array<{ event: string; data: Record<string, unknown> }>
  >([]);
  const [isTriageStreaming, setIsTriageStreaming] = useState(false);

  const [refactorResult, setRefactorResult] = useState<RefactorResult | null>(null);
  const [isRefactoring, setIsRefactoring] = useState(false);

  const [activeApproval, setActiveApproval] = useState<ApprovalBundle | null>(null);
  const [replayStagingId, setReplayStagingId] = useState<number | null>(null);
  const [lastReceipt, setLastReceipt] = useState<Record<string, unknown> | null>(null);
  const [isExecuting, setIsExecuting] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const refreshData = useCallback(async () => {
    try {
      setBannerError(null);
      const [ov, gr, st, au, hist, led] = await Promise.all([
        api.overview(),
        api.graph(),
        api.staging(),
        api.auditLogs(),
        api.approvalHistory(),
        api.ledger(),
      ]);
      setOverview(ov);
      setDag(gr.dag);
      setOverrides(gr.overrides.findings || []);
      setStagingRows(st.rows || []);
      setAuditLogs(au.logs || []);
      setApprovalHistory(hist.receipts || []);
      setLedgerData(led);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    refreshData();
  }, [refreshData]);

  const handleSimulateWebhook = async () => {
    try {
      setBannerError(null);
      const deliveryId = `WH-3PL-DEMO-${Date.now()}`;
      const res = await api.simulateWebhook({
        event_type: "GRN_RECEIVED",
        webhook_delivery_id: deliveryId,
        asn_number: `ASN-${Math.floor(100000 + Math.random() * 900000)}`,
        po_line_id: 1,
        qty: 999.0,
        warehouse_code: "MUM-01",
        grn_remarks:
          "Simulated tolerance breach with Aadhaar 499118665246 and ERP document 4920184756129380.",
      });
      await refreshData();
      const staging = res.staging as Record<string, unknown> | undefined;
      if (staging?.id) {
        handleRunTriage(Number(staging.id));
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRunTriage = (stagingId?: number) => {
    setIsTriageStreaming(true);
    setTriageSseEvents([]);
    setBannerError(null);

    const params = new URLSearchParams();
    if (stagingId) params.set("staging_id", String(stagingId));
    const url = `${API_BASE}/api/agents/triage/stream${params.toString() ? `?${params.toString()}` : ""}`;
    const es = new EventSource(url);

    const recordEvent = (event: string, raw: string) => {
      try {
        const data = JSON.parse(raw) as Record<string, unknown>;
        setTriageSseEvents((prev) => [...prev, { event, data }]);
        if (event === "triage_complete") {
          setTriageResult(data as unknown as TriageResult);
          setIsTriageStreaming(false);
          es.close();
          refreshData();
        }
      } catch {
        // Ignore malformed frame
      }
    };

    for (const evName of ["thought", "tool_call", "tool_result", "triage_complete"]) {
      es.addEventListener(evName, (ev) => recordEvent(evName, (ev as MessageEvent).data));
    }
    es.onerror = () => {
      setIsTriageStreaming(false);
      es.close();
    };
  };

  const handleRunRefactor = (runVerification: boolean) => {
    setIsRefactoring(true);
    setBannerError(null);
    const url = `${API_BASE}/api/agents/refactor/stream?run_verification=${runVerification}&verify_limit=150`;
    const es = new EventSource(url);

    es.addEventListener("refactor_complete", (ev) => {
      try {
        const data = JSON.parse((ev as MessageEvent).data) as RefactorResult;
        setRefactorResult(data);
        setActiveApproval(data.approval);
        setReplayStagingId(null);
        setLastReceipt(null);
      } finally {
        setIsRefactoring(false);
        es.close();
        refreshData();
      }
    });

    es.onerror = () => {
      setIsRefactoring(false);
      es.close();
    };
  };

  const handlePrepareReplayApproval = async (stagingId: number, webhookId: string) => {
    try {
      const encoder = new TextEncoder();
      const digest = await crypto.subtle.digest("SHA-256", encoder.encode(`REPLAY:${stagingId}:${webhookId}`));
      const hashHex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

      const bundle = await api.prepareApproval({
        action_type: "REPLAY_WEBHOOK",
        target_ast_hash: hashHex,
        db_branch_id: "main",
      });
      setActiveApproval(bundle);
      setReplayStagingId(stagingId);
      setLastReceipt(null);
      setActiveTab("approval");
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExecuteApproval = async (approvedBy: string, runBatchImmediately: boolean) => {
    if (!activeApproval) return;
    setIsExecuting(true);
    setBannerError(null);
    try {
      const receipt = await api.executeApproval({
        ...activeApproval,
        approved_by: approvedBy,
        plpgsql_sql: refactorResult?.procedure.plpgsql_sql,
        staging_id: replayStagingId ?? undefined,
        run_batch_immediately: runBatchImmediately,
      });
      setLastReceipt(receipt);
      await refreshData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsExecuting(false);
    }
  };

  const pendingCount = overview?.staging_by_status?.PENDING ?? 0;
  const exceptionCount =
    (overview?.staging_by_status?.EXCEPTION_OVER_TOLERANCE ?? 0) +
    (overview?.staging_by_status?.DEAD_LETTER ?? 0);

  return (
    <div className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
      {/* Top Control Header */}
      <header className="mb-6 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/20 text-cyan-400">
              <ShieldCheck className="h-5 w-5" />
            </span>
            <h1 className="text-xl font-bold tracking-tight text-slate-100 sm:text-2xl">
              ERP Exception Intelligence &amp; Modernization Control Plane
            </h1>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Zero-Trust MCP Diagnostics · tree-sitter + sqlglot AST Refactoring · Twin-Branch Neon Equivalence
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleSimulateWebhook}
            data-testid="simulate-webhook-btn"
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/50 bg-rose-950/40 px-3 py-2 text-xs font-medium text-rose-200 hover:bg-rose-900/50"
          >
            <Webhook className="h-3.5 w-3.5" />
            Simulate Failed 3PL GRN
          </button>
          <button
            type="button"
            onClick={refreshData}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </header>

      {bannerError && (
        <div className="mb-5 flex items-center gap-2 rounded-lg border border-rose-500/50 bg-rose-950/40 px-4 py-3 text-xs text-rose-200">
          <AlertOctagon className="h-4 w-4 shrink-0" />
          <span>{bannerError}</span>
        </div>
      )}

      {/* KPI Strip */}
      <section className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">O2C PO Lines</div>
          <div className="mt-1 font-mono text-2xl font-bold text-slate-100">
            {overview?.po_lines?.toLocaleString() ?? "—"}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Pending GRNs</div>
          <div className="mt-1 font-mono text-2xl font-bold text-amber-300">
            {pendingCount.toLocaleString()}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Exceptions / Dead-Letter</div>
          <div className="mt-1 font-mono text-2xl font-bold text-rose-400">
            {exceptionCount.toLocaleString()}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Posted GRN Ledger</div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-400">
            {overview?.grn_ledger?.toLocaleString() ?? "—"}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Zero-Trust MCP Guard</div>
          <div className="mt-1 flex items-center gap-2 font-mono text-sm font-semibold text-cyan-300">
            <Activity className="h-4 w-4" />
            {overview?.audit_stats?.blocked_calls ?? 0} blocked ·{" "}
            {overview?.audit_stats?.total_pii_redactions ?? 0} PII scrubbed
          </div>
        </div>
      </section>

      {/* Navigation Tabs */}
      <nav className="mb-6 flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {(
          [
            { id: "triage", label: "Incident Triage Graph" },
            { id: "diff", label: "Diff & Equivalence Viewer" },
            { id: "approval", label: "HMAC Approval Gate" },
            { id: "audit", label: "MCP Audit Log & O2C Ledger" },
          ] as Array<{ id: TabId; label: string }>
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            data-testid={`tab-${tab.id}`}
            onClick={() => setActiveTab(tab.id)}
            className={`rounded-lg px-4 py-2 text-sm font-medium transition ${
              activeTab === tab.id
                ? "bg-cyan-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      {/* Active Workspace View */}
      {activeTab === "triage" && (
        <IncidentTriageGraph
          dag={dag}
          overrides={overrides}
          triageResult={triageResult}
          sseEvents={triageSseEvents}
          isStreaming={isTriageStreaming}
          onRunTriage={handleRunTriage}
          onPrepareReplayApproval={handlePrepareReplayApproval}
          stagingRows={stagingRows}
        />
      )}

      {activeTab === "diff" && (
        <DiffEquivalenceViewer
          refactorResult={refactorResult}
          isRefactoring={isRefactoring}
          onRunRefactor={handleRunRefactor}
          onGoToApproval={() => setActiveTab("approval")}
        />
      )}

      {activeTab === "approval" && (
        <HmacApprovalGate
          approval={activeApproval}
          plpgsqlSql={refactorResult?.procedure.plpgsql_sql ?? null}
          stagingId={replayStagingId}
          history={approvalHistory}
          onExecuteApproval={handleExecuteApproval}
          lastReceipt={lastReceipt}
          isExecuting={isExecuting}
        />
      )}

      {activeTab === "audit" && (
        <AuditAndLedgerPanel
          auditLogs={auditLogs}
          ledgerData={ledgerData}
          onRunMcpQuery={async (sql) => {
            try {
              return await api.runMcpQuery(sql);
            } finally {
              await refreshData();
            }
          }}
        />
      )}
    </div>
  );
}
