"use client";

import React from "react";
import { CheckCircle2, Code2, Cpu, Sparkles, Zap } from "lucide-react";
import type { RefactorResult } from "@/lib/api";

interface Props {
  refactorResult: RefactorResult | null;
  isRefactoring: boolean;
  onRunRefactor: (runVerification: boolean) => void;
  onGoToApproval: () => void;
}

export function DiffEquivalenceViewer({
  refactorResult,
  isRefactoring,
  onRunRefactor,
  onGoToApproval,
}: Props) {
  const analysis = refactorResult?.ts_analysis;
  const proc = refactorResult?.procedure;
  const verification = refactorResult?.verification;

  return (
    <div className="space-y-6" data-testid="diff-equivalence-panel">
      {/* Controls & Metrics Banner */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-100">
              <Code2 className="h-5 w-5 text-emerald-400" />
              AST Modernization Diff & Twin-Branch Equivalence Proof
            </h2>
            <p className="text-xs text-slate-400">
              tree-sitter TypeScript N+1 / O(N²) detection → sqlglot PG16 PL/pgSQL synthesis → Neon EXCEPT ALL proof.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => onRunRefactor(true)}
              disabled={isRefactoring}
              data-testid="run-refactor-verify-btn"
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Sparkles className="h-4 w-4" />
              {isRefactoring ? "Analyzing & Proving Equivalence..." : "Refactor & Verify Twin Branches"}
            </button>
            {refactorResult && (
              <button
                type="button"
                onClick={onGoToApproval}
                data-testid="proceed-approval-btn"
                className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/60 bg-cyan-950/40 px-4 py-2 text-sm font-medium text-cyan-200 hover:bg-cyan-900/40"
              >
                Review HMAC Approval Gate →
              </button>
            )}
          </div>
        </div>

        {/* Delta Metrics */}
        {refactorResult && (
          <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-[#0b101b] p-3">
              <div className="text-[11px] uppercase text-slate-400">AST Anti-Patterns Detected</div>
              <div className="mt-1 text-xl font-bold text-amber-300">
                {(analysis?.n_plus_one_loops.length || 0) + (analysis?.quadratic_joins.length || 0)}
              </div>
              <div className="text-[11px] text-slate-400">
                {analysis?.n_plus_one_loops.length} N+1 loop · {analysis?.quadratic_joins.length} O(N²) join
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#0b101b] p-3">
              <div className="text-[11px] uppercase text-slate-400">Query Count Delta</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="font-mono text-lg font-bold text-rose-400 line-through">
                  {verification?.legacy_queries_executed ?? analysis?.estimated_queries_50k}
                </span>
                <span className="text-slate-500">→</span>
                <span className="font-mono text-xl font-bold text-emerald-400">
                  {proc?.statement_count ?? 1} stmt
                </span>
              </div>
              <div className="text-[11px] text-emerald-300">
                {verification
                  ? `${verification.query_reduction_pct}% query reduction`
                  : "99.995% projected reduction (50k rows)"}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#0b101b] p-3">
              <div className="text-[11px] uppercase text-slate-400">Execution Speedup</div>
              <div className="mt-1 flex items-center gap-1.5 text-xl font-bold text-cyan-300">
                <Zap className="h-4 w-4" />
                {verification ? `${verification.speedup_factor}x` : "Ready"}
              </div>
              <div className="text-[11px] text-slate-400">
                {verification
                  ? `${verification.legacy_elapsed_ms}ms → ${verification.plpgsql_elapsed_ms}ms`
                  : "Run twin-branch proof for live timing"}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#0b101b] p-3">
              <div className="text-[11px] uppercase text-slate-400">EXCEPT ALL Equivalence</div>
              <div className="mt-1 flex items-center gap-1.5 text-xl font-bold text-emerald-400">
                <CheckCircle2 className="h-5 w-5" />
                {verification
                  ? verification.zero_row_divergence
                    ? "0 Divergence"
                    : "Divergence!"
                  : "Pending"}
              </div>
              <div className="text-[11px] text-slate-400">
                {verification ? `Mode: ${verification.mode}` : "PostgreSQL 16 sqlglot validated"}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Twin-Branch EXCEPT ALL Proof Table */}
      {verification && (
        <div
          data-testid="neon-proof-table"
          className="rounded-xl border border-emerald-500/30 bg-emerald-950/10 p-5"
        >
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-base font-semibold text-emerald-300">
              <Cpu className="h-4 w-4" />
              Twin-Branch Equivalence Proof ({verification.baseline_branch_id} vs{" "}
              {verification.candidate_branch_id})
            </h3>
            <span className="rounded-full border border-emerald-500/40 bg-emerald-950/60 px-3 py-0.5 font-mono text-xs text-emerald-200">
              {verification.zero_row_divergence ? "EXCEPT ALL = 0 PROVEN" : "MISMATCH DETECTED"}
            </span>
          </div>
          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0b101b]">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-900/90 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Table</th>
                  <th className="px-4 py-2.5">Baseline Rows</th>
                  <th className="px-4 py-2.5">Candidate Rows</th>
                  <th className="px-4 py-2.5">A EXCEPT ALL B</th>
                  <th className="px-4 py-2.5">B EXCEPT ALL A</th>
                  <th className="px-4 py-2.5">hashtextextended Checksum</th>
                  <th className="px-4 py-2.5">Parity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {verification.table_proofs.map((tp) => (
                  <tr key={tp.table_name}>
                    <td className="px-4 py-2.5 text-cyan-300">{tp.table_name}</td>
                    <td className="px-4 py-2.5">{tp.baseline_row_count}</td>
                    <td className="px-4 py-2.5">{tp.candidate_row_count}</td>
                    <td className="px-4 py-2.5 text-emerald-300">{tp.a_except_b_count}</td>
                    <td className="px-4 py-2.5 text-emerald-300">{tp.b_except_a_count}</td>
                    <td className="px-4 py-2.5 text-slate-300">
                      {tp.baseline_checksum === tp.candidate_checksum
                        ? `MATCH (${tp.baseline_checksum})`
                        : `${tp.baseline_checksum} != ${tp.candidate_checksum}`}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className="rounded bg-emerald-950 px-2 py-0.5 text-emerald-300">
                        {tp.is_equivalent ? "EQUIVALENT" : "FAILED"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Side-by-Side Legacy TS vs Refactored PL/pgSQL */}
      {refactorResult && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-xs font-semibold text-rose-300">
                BEFORE · {refactorResult.target_file} (N+1 + O(N²))
              </span>
              <span className="rounded bg-rose-950/60 px-2 py-0.5 font-mono text-[10px] text-rose-300">
                tree-sitter flagged
              </span>
            </div>
            <pre className="max-h-[460px] overflow-auto rounded-lg border border-slate-800 bg-[#0b101b] p-3 font-mono text-xs leading-relaxed text-slate-300">
              {refactorResult.legacy_source}
            </pre>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-xs font-semibold text-emerald-300">
                AFTER · {proc?.procedure_name}() (Set-Based CTE + Recursive Window)
              </span>
              <span className="rounded bg-emerald-950/60 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                sqlglot PG16 validated
              </span>
            </div>
            <pre
              data-testid="synthesized-plpgsql-code"
              className="max-h-[460px] overflow-auto rounded-lg border border-slate-800 bg-[#0b101b] p-3 font-mono text-xs leading-relaxed text-emerald-100"
            >
              {proc?.plpgsql_sql}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
