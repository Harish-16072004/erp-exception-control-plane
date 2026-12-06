# 50k-Row ERP Batch Modernization Benchmark Report

- **Verification ID:** `ver-092e3c3d9d`
- **Verification Mode:** `local_twin_db`
- **Target Legacy Script:** `legacy-jobs/reconcile_grns.ts`
- **Synthesized Procedure:** `reconcile_pending_grns_batch` (AST SHA-256: `39de340b9f9bdb749076c2f0b9f92164b8305d5b9358ccc5687a84b0cf2c28bc`)
- **Branches Cleaned Up:** `True`

## Performance & Query Reduction

| Metric | Legacy TypeScript (`N+1` + `O(N^2)`) | Refactored `PL/pgSQL` (CTE + Window) | Impact |
| :--- | ---: | ---: | :--- |
| **SQL Queries Executed** | 242,162 | 1 | **99.9996% reduction** |
| **Execution Latency (ms)** | 429,498.30 ms | 3,612.08 ms | **118.91x faster** |
| **Node.js Peak Heap (MB)** | 50.40 MB | 0.00 MB (in-DB CTE) | Eliminates Node.js heap spikes |
| **Zero Row Divergence** | Baseline | `TRUE` | 100% deterministic parity |

## Deterministic Equivalence Proof (`EXCEPT ALL` & `hashtextextended`)

| Table | Baseline Rows | Candidate Rows | `A EXCEPT ALL B` | `B EXCEPT ALL A` | Checksum | Result |
| :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| `o2c_grn_ledger` | 47,510 | 47,510 | 0 | 0 | `6104435688439112326` | PASS |
| `o2c_grn_staging` | 50,000 | 50,000 | 0 | 0 | `-7913947222978832046` | PASS |
| `o2c_gl_journal_entries` | 47,510 | 47,510 | 0 | 0 | `1537369599990282140` | PASS |
