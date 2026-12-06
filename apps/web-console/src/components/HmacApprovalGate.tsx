"use client";

import React, { useEffect, useState } from "react";
import { CheckCircle2, Clock, KeyRound, Lock, ShieldAlert } from "lucide-react";
import type { ActionLedgerEntry, ApprovalBundle } from "@/lib/api";

interface Props {
  approval: ApprovalBundle | null;
  plpgsqlSql: string | null;
  stagingId?: number | null;
  history: ActionLedgerEntry[];
  onExecuteApproval: (approvedBy: string, runBatchImmediately: boolean) => Promise<void>;
  lastReceipt: Record<string, unknown> | null;
  isExecuting: boolean;
}

export function HmacApprovalGate({
  approval,
  plpgsqlSql,
  stagingId,
  history,
  onExecuteApproval,
  lastReceipt,
  isExecuting,
}: Props) {
  const [approvedBy, setApprovedBy] = useState("principal-erp-architect@enterprise.local");
  const [runBatchImmediately, setRunBatchImmediately] = useState(true);
  const [secondsLeft, setSecondsLeft] = useState<number | null>(null);

  useEffect(() => {
    if (!approval?.expires_at) {
      setSecondsLeft(null);
      return;
    }
    const update = () => {
      const diff = Math.max(
        0,
        Math.floor((new Date(approval.expires_at).getTime() - Date.now()) / 1000)
      );
      setSecondsLeft(diff);
    };
    update();
    const timer = setInterval(update, 1000);
    return () => clearInterval(timer);
  }, [approval?.expires_at]);

  return (
    <div className="space-y-6" data-testid="hmac-approval-panel">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-100">
              <KeyRound className="h-5 w-5 text-amber-400" />
              HMAC-SHA256 Human-in-the-Loop Approval Gate
            </h2>
            <p className="text-xs text-slate-400">
              Mutating deployments and webhook replays require a signed canonical payload backed by PostgreSQL advisory-locked idempotency.
            </p>
          </div>
          {secondsLeft !== null && (
            <div className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-950/40 px-3 py-1 font-mono text-xs text-amber-200">
              <Clock className="h-3.5 w-3.5" />
              Expires in {Math.floor(secondsLeft / 60)}m {secondsLeft % 60}s
            </div>
          )}
        </div>

        {!approval ? (
          <div className="rounded-lg border border-slate-800 bg-[#0b101b] p-6 text-center text-sm text-slate-400">
            No pending signed approval payload. Run{" "}
            <strong className="text-emerald-300">Refactor &amp; Verify Twin Branches</strong> or select{" "}
            <strong className="text-amber-300">Prepare Replay Approval</strong> on a dead-letter webhook.
          </div>
        ) : (
          <div className="grid gap-6 lg:grid-cols-2">
            {/* Canonical Metadata */}
            <div className="space-y-3 rounded-lg border border-slate-800 bg-[#0b101b] p-4 font-mono text-xs">
              <div className="flex justify-between border-b border-slate-800 pb-2">
                <span className="text-slate-400">action_type</span>
                <span className="font-semibold text-amber-300">{approval.action_type}</span>
              </div>
              <div className="flex justify-between border-b border-slate-800 pb-2">
                <span className="text-slate-400">db_branch_id</span>
                <span className="text-cyan-300">{approval.db_branch_id}</span>
              </div>
              <div className="flex justify-between border-b border-slate-800 pb-2">
                <span className="text-slate-400">idempotency_key</span>
                <span className="text-slate-200">{approval.idempotency_key}</span>
              </div>
              <div className="border-b border-slate-800 pb-2">
                <div className="text-slate-400">target_ast_hash (SHA-256)</div>
                <div className="mt-1 break-all text-emerald-300">{approval.target_ast_hash}</div>
              </div>
              <div>
                <div className="text-slate-400">hmac_signature (HMAC-SHA256)</div>
                <div className="mt-1 break-all text-indigo-300">{approval.hmac_signature}</div>
              </div>
            </div>

            {/* Sign-off Form */}
            <div className="flex flex-col justify-between space-y-4 rounded-lg border border-slate-800 bg-[#0b101b] p-4">
              <div className="space-y-3">
                <label className="block text-xs font-medium text-slate-300">
                  Approver Identity (recorded in mcp_action_ledger)
                  <input
                    type="text"
                    value={approvedBy}
                    onChange={(e) => setApprovedBy(e.target.value)}
                    data-testid="approver-input"
                    className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </label>

                {approval.action_type === "DEPLOY_PLPGSQL" && (
                  <label className="flex items-center gap-2 text-xs text-slate-300">
                    <input
                      type="checkbox"
                      checked={runBatchImmediately}
                      onChange={(e) => setRunBatchImmediately(e.target.checked)}
                      className="rounded border-slate-600 bg-slate-900"
                    />
                    Execute <code className="text-emerald-300">CALL reconcile_pending_grns_batch()</code> immediately after deployment
                  </label>
                )}

                {approval.action_type === "REPLAY_WEBHOOK" && stagingId && (
                  <div className="rounded border border-amber-500/30 bg-amber-950/20 p-2 font-mono text-xs text-amber-200">
                    Target Staging Row ID: #{stagingId}
                  </div>
                )}

                {plpgsqlSql && approval.action_type === "DEPLOY_PLPGSQL" && (
                  <div className="rounded border border-slate-800 bg-slate-950 p-2 text-[11px] text-slate-400">
                    Verified PL/pgSQL routine ready ({plpgsqlSql.length} chars).
                  </div>
                )}
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={isExecuting || secondsLeft === 0}
                  onClick={() => onExecuteApproval(approvedBy, runBatchImmediately)}
                  data-testid="execute-hmac-approval-btn"
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-amber-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-amber-400 disabled:opacity-50"
                >
                  <Lock className="h-4 w-4" />
                  {isExecuting ? "Verifying & Executing..." : "Sign & Execute Approved Action"}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Execution Receipt Banner */}
        {lastReceipt && (
          <div
            data-testid="execution-receipt-banner"
            className="mt-4 rounded-lg border border-emerald-500/40 bg-emerald-950/30 p-4"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
              <CheckCircle2 className="h-4 w-4" />
              Execution Receipt Verified (idempotent_replay: {String(lastReceipt.idempotent_replay)})
            </div>
            <pre className="mt-2 overflow-auto font-mono text-xs text-emerald-100">
              {JSON.stringify(lastReceipt, null, 2)}
            </pre>
          </div>
        )}
      </div>

      {/* Action Ledger History */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-100">
          <ShieldAlert className="h-4 w-4 text-cyan-400" />
          Idempotent Action Ledger History (`mcp_action_ledger`)
        </h3>
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0b101b]">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
              <tr>
                <th className="px-3 py-2">Idempotency Key</th>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2">Branch</th>
                <th className="px-3 py-2">Approved By</th>
                <th className="px-3 py-2">Receipt</th>
                <th className="px-3 py-2">Executed At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-4 text-center text-slate-500">
                    No approved mutations executed yet.
                  </td>
                </tr>
              ) : (
                history.map((item) => (
                  <tr key={item.idempotency_key}>
                    <td className="px-3 py-2 text-slate-300">{item.idempotency_key.slice(0, 14)}...</td>
                    <td className="px-3 py-2 text-amber-300">{item.action_type}</td>
                    <td className="px-3 py-2 text-cyan-300">{item.db_branch_id}</td>
                    <td className="px-3 py-2 text-slate-200">{item.approved_by}</td>
                    <td className="px-3 py-2 text-emerald-300">
                      {JSON.stringify(item.execution_receipt)}
                    </td>
                    <td className="px-3 py-2 text-slate-400">{item.executed_at}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
