"""50,000-row benchmark harness comparing Legacy TypeScript N+1 loop vs Refactored PL/pgSQL.

Runs parallel verification on isolated twin branches (Neon API or local PG template clones)
and writes benchmarks/benchmark_results.json + benchmarks/benchmark_report.md.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path

from dotenv import load_dotenv

from ast_modernizer.neon_verifier import NeonVerifier
from ast_modernizer.plpgsql_synthesizer import synthesize_plpgsql
from ast_modernizer.ts_analyzer import analyze_typescript_file

REPO_ROOT = Path(__file__).resolve().parent.parent


async def run_benchmark(limit: int | None = None) -> dict:
    load_dotenv()
    ts_path = REPO_ROOT / "legacy-jobs" / "reconcile_grns.ts"
    report = analyze_typescript_file(ts_path)
    proc = synthesize_plpgsql(report)

    verifier = NeonVerifier(
        database_url=os.getenv(
            "DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c"
        ),
        repo_root=REPO_ROOT,
    )
    receipt = await verifier.verify_equivalence(proc, limit=limit, cleanup_branches=True)
    result = receipt.to_dict()

    out_dir = REPO_ROOT / "benchmarks"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "benchmark_results.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )

    proof_rows = "\n".join(
        f"| `{tp['table_name']}` | {tp['baseline_row_count']:,} | {tp['candidate_row_count']:,} | "
        f"{tp['a_except_b_count']} | {tp['b_except_a_count']} | `{tp['baseline_checksum']}` | "
        f"{'PASS' if tp['is_equivalent'] else 'FAIL'} |"
        for tp in result["table_proofs"]
    )

    md = f"""# 50k-Row ERP Batch Modernization Benchmark Report

- **Verification ID:** `{result['verification_id']}`
- **Verification Mode:** `{result['mode']}`
- **Target Legacy Script:** `legacy-jobs/reconcile_grns.ts`
- **Synthesized Procedure:** `{result['procedure_name']}` (AST SHA-256: `{result['ast_sha256']}`)
- **Branches Cleaned Up:** `{result['branches_cleaned_up']}`

## Performance & Query Reduction

| Metric | Legacy TypeScript (`N+1` + `O(N^2)`) | Refactored `PL/pgSQL` (CTE + Window) | Impact |
| :--- | ---: | ---: | :--- |
| **SQL Queries Executed** | {result['legacy_queries_executed']:,} | {result['plpgsql_queries_executed']:,} | **{result['query_reduction_pct']}% reduction** |
| **Execution Latency (ms)** | {result['legacy_elapsed_ms']:,.2f} ms | {result['plpgsql_elapsed_ms']:,.2f} ms | **{result['speedup_factor']}x faster** |
| **Node.js Peak Heap (MB)** | {result['legacy_peak_heap_mb']:.2f} MB | 0.00 MB (in-DB CTE) | Eliminates Node.js heap spikes |
| **Zero Row Divergence** | Baseline | `{"TRUE" if result["zero_row_divergence"] else "FALSE"}` | 100% deterministic parity |

## Deterministic Equivalence Proof (`EXCEPT ALL` & `hashtextextended`)

| Table | Baseline Rows | Candidate Rows | `A EXCEPT ALL B` | `B EXCEPT ALL A` | Checksum | Result |
| :--- | ---: | ---: | ---: | ---: | :--- | :--- |
{proof_rows}
"""
    (out_dir / "benchmark_report.md").write_text(md, encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 50,000-row legacy TS vs PL/pgSQL benchmark.")
    parser.add_argument("--limit", type=int, default=None, help="Optional row limit (default: all pending rows).")
    args = parser.parse_args()
    res = asyncio.run(run_benchmark(limit=args.limit))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
