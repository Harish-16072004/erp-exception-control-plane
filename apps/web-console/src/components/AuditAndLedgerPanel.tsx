"use client";

import React, { useState } from "react";
import { FileText, Shield, Terminal } from "lucide-react";
import { API_BASE, type AuditLogEntry } from "@/lib/api";

interface Props {
  auditLogs: AuditLogEntry[];
  ledgerData: {
    ledger: Array<Record<string, unknown>>;
    invoices: Array<Record<string, unknown>>;
    journals: Array<Record<string, unknown>>;
  } | null;
  onRunMcpQuery: (sql: string) => Promise<Record<string, unknown>>;
}

export function AuditAndLedgerPanel({ auditLogs, ledgerData, onRunMcpQuery }: Props) {
  const [sqlInput, setSqlInput] = useState(
    "SELECT id, po_number, vendor_id, vendor_bank_iban, warehouse_code, erp_document_id FROM o2c_po_lines_view LIMIT 5"
  );
  const [queryOutput, setQueryOutput] = useState<string>("");
  const [queryError, setQueryError] = useState<string>("");

  const handleRunSql = async (sqlToRun?: string) => {
    const target = sqlToRun || sqlInput;
    if (sqlToRun) setSqlInput(sqlToRun);
    setQueryError("");
    setQueryOutput("");
    try {
      const res = await onRunMcpQuery(target);
      setQueryOutput(JSON.stringify(res, null, 2));
    } catch (err) {
      setQueryError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-6" data-testid="audit-ledger-panel">
      {/* Zero-Trust SQL Probe Sandbox */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-100">
            <Terminal className="h-5 w-5 text-cyan-400" />
            Zero-Trust MCP SQL Sandbox (`sqlglot` AST + CLS + PII)
          </h2>
          <div className="flex flex-wrap gap-2 text-xs">
            <button
              type="button"
              onClick={() =>
                handleRunSql(
                  "SELECT id, po_number, vendor_bank_iban, unit_cost_margin FROM o2c_po_lines_view LIMIT 5"
                )
              }
              className="rounded border border-amber-500/40 bg-amber-950/40 px-2.5 py-1 text-amber-200 hover:bg-amber-900/50"
            >
              Test CLS Rewrite
            </button>
            <button
              type="button"
              onClick={() => handleRunSql("DROP TABLE o2c_po_lines")}
              className="rounded border border-rose-500/40 bg-rose-950/40 px-2.5 py-1 text-rose-200 hover:bg-rose-900/50"
            >
              Test DDL Block
            </button>
          </div>
        </div>

        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            type="text"
            value={sqlInput}
            onChange={(e) => setSqlInput(e.target.value)}
            data-testid="mcp-sql-input"
            className="flex-1 rounded-lg border border-slate-700 bg-[#0b101b] px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => handleRunSql()}
            data-testid="mcp-sql-run-btn"
            className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Execute via MCP Gate
          </button>
        </div>

        {queryError && (
          <div
            data-testid="mcp-sql-error"
            className="mt-3 rounded-lg border border-rose-500/40 bg-rose-950/30 p-3 font-mono text-xs text-rose-200"
          >
            {queryError}
          </div>
        )}
        {queryOutput && (
          <pre
            data-testid="mcp-sql-output"
            className="mt-3 max-h-56 overflow-auto rounded-lg border border-slate-800 bg-[#0b101b] p-3 font-mono text-xs text-emerald-200"
          >
            {queryOutput}
          </pre>
        )}
      </div>

      {/* Live MCP Security Audit Log */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-100">
          <Shield className="h-4 w-4 text-emerald-400" />
          Live MCP Security Audit Log (`mcp_audit_log`)
        </h3>
        <div className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-[#0b101b]">
          <table className="w-full text-left text-xs" data-testid="audit-log-table">
            <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
              <tr>
                <th className="px-3 py-2">Trace ID</th>
                <th className="px-3 py-2">Tool</th>
                <th className="px-3 py-2">Status</th>
                <th className="px-3 py-2">CLS Redacted</th>
                <th className="px-3 py-2">PII Scrubbed</th>
                <th className="px-3 py-2">Reason / Sanitized SQL</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="px-3 py-2 text-slate-400">{log.trace_id}</td>
                  <td className="px-3 py-2 text-cyan-300">{log.tool_name}</td>
                  <td className="px-3 py-2">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] ${
                        log.status.startsWith("BLOCKED")
                          ? "bg-rose-950 text-rose-300"
                          : log.status === "REDACTED_CLS"
                            ? "bg-amber-950 text-amber-300"
                            : "bg-emerald-950 text-emerald-300"
                      }`}
                    >
                      {log.status}
                    </span>
                  </td>
                  <td className="px-3 py-2 text-amber-300">
                    {log.cls_redacted_columns.join(", ") || "-"}
                  </td>
                  <td className="px-3 py-2 text-indigo-300">{log.pii_redactions_count}</td>
                  <td className="max-w-xs truncate px-3 py-2 text-slate-300">
                    {log.block_reason || log.sanitized_sql || "-"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Downstream O2C Ledger & AP Invoices */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 text-base font-semibold text-slate-100">
            Posted GRN Ledger (`o2c_grn_ledger`)
          </h3>
          <div className="max-h-64 overflow-auto rounded-lg border border-slate-800 bg-[#0b101b]">
            <table className="w-full text-left text-xs" data-testid="grn-ledger-table">
              <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
                <tr>
                  <th className="px-3 py-2">Ledger ID</th>
                  <th className="px-3 py-2">PO</th>
                  <th className="px-3 py-2">Qty</th>
                  <th className="px-3 py-2">Override</th>
                  <th className="px-3 py-2">Batch Run</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {(ledgerData?.ledger || []).map((row) => (
                  <tr key={String(row.id)}>
                    <td className="px-3 py-2">{String(row.id)}</td>
                    <td className="px-3 py-2 text-cyan-300">{String(row.po_number)}</td>
                    <td className="px-3 py-2 text-emerald-300">{String(row.qty)}</td>
                    <td className="px-3 py-2">
                      {row.override_applied ? (
                        <span className="rounded bg-amber-950 px-1.5 py-0.5 text-[10px] text-amber-300">
                          BLR-02
                        </span>
                      ) : (
                        "-"
                      )}
                    </td>
                    <td className="px-3 py-2 text-slate-400">{String(row.batch_run_id)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-100">
            <FileText className="h-4 w-4 text-emerald-400" />
            AP Three-Way Match Invoices (`o2c_ap_invoices`)
          </h3>
          <div className="max-h-64 overflow-auto rounded-lg border border-slate-800 bg-[#0b101b]">
            <table className="w-full text-left text-xs" data-testid="ap-invoices-table">
              <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
                <tr>
                  <th className="px-3 py-2">Invoice #</th>
                  <th className="px-3 py-2">Vendor</th>
                  <th className="px-3 py-2">Amount</th>
                  <th className="px-3 py-2">Match</th>
                  <th className="px-3 py-2">Document</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {(ledgerData?.invoices || []).map((inv) => (
                  <tr key={String(inv.id)}>
                    <td className="px-3 py-2 text-cyan-300">{String(inv.invoice_number)}</td>
                    <td className="px-3 py-2">{String(inv.vendor_id)}</td>
                    <td className="px-3 py-2 text-emerald-300">${String(inv.total_amount)}</td>
                    <td className="px-3 py-2">{String(inv.three_way_match_status)}</td>
                    <td className="px-3 py-2">
                      <a
                        href={`${API_BASE}/api/o2c/invoices/${inv.id}/document`}
                        target="_blank"
                        rel="noreferrer"
                        className="text-cyan-400 hover:underline"
                      >
                        Preview PDF/HTML
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
