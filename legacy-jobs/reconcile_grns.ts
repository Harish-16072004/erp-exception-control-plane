/**
 * LEGACY GRN RECONCILIATION BATCH JOB (Modernization Target & Baseline)
 *
 * Intentionally preserves legacy anti-patterns for AST detection and benchmarking:
 * 1. N+1 query loop across pending staging lines (1 initial read + 4-5 per-row SQL round-trips)
 * 2. O(N^2) nested .filter() / .find() in-memory lookup against vendor override rules
 * 3. Embedded undocumented business constants & conditional overrides (warehouse BLR-02)
 */

import { Pool } from "pg";

interface PendingGrnRow {
  id: number;
  webhook_delivery_id: string;
  po_line_id: number;
  qty: string;
  warehouse_code: string;
  created_at: string;
}

interface PoLineRow {
  id: number;
  vendor_id: string;
  ordered_qty: string;
  unit_price: string;
  tolerance_pct: string;
  warehouse_code: string;
  currency: string;
}

interface VendorOverrideRule {
  vendor_id: string;
  warehouse_code: string;
  override_tolerance_pct: number;
  reason: string;
}

const DEFAULT_TOLERANCE_PCT = 5.0;
const BLR_OVERRIDE_TOLERANCE_PCT = 15.0;
const OVERRIDE_VENDOR_ID = "VEND-BLR-09";
const OVERRIDE_WAREHOUSE = "BLR-02";

const VENDOR_OVERRIDE_CATALOG: VendorOverrideRule[] = [
  {
    vendor_id: "VEND-BLR-09",
    warehouse_code: "BLR-02",
    override_tolerance_pct: BLR_OVERRIDE_TOLERANCE_PCT,
    reason: "Undocumented BLR-02 3PL dock shrinkage tolerance hotfix",
  },
  {
    vendor_id: "VEND-MUM-01",
    warehouse_code: "MUM-01",
    override_tolerance_pct: DEFAULT_TOLERANCE_PCT,
    reason: "Standard tolerance",
  },
];

function roundQty(value: number): number {
  return Math.round(value * 10000) / 10000;
}

function roundCurrency(value: number): number {
  return Math.round(value * 100) / 100;
}

export interface BatchMetrics {
  batchRunId: string;
  queriesExecuted: number;
  elapsedMs: number;
  peakHeapMb: number;
  totalPending: number;
  postedCount: number;
  exceptionCount: number;
  overrideCount: number;
}

export async function reconcilePendingGrns(
  databaseUrl: string,
  batchRunId = "BATCH-BASELINE-001",
  limit?: number
): Promise<BatchMetrics> {
  const pool = new Pool({ connectionString: databaseUrl });
  const startNs = process.hrtime.bigint();
  let queriesExecuted = 0;
  let postedCount = 0;
  let exceptionCount = 0;
  let overrideCount = 0;
  let peakHeapBytes = process.memoryUsage().heapUsed;

  try {
    const limitClause = limit && limit > 0 ? `LIMIT ${Math.floor(limit)}` : "";
    const pendingResult = await pool.query<PendingGrnRow>(
      `SELECT id, webhook_delivery_id, po_line_id, qty, warehouse_code, created_at
       FROM o2c_grn_staging
       WHERE status = 'PENDING'
       ORDER BY created_at ASC, id ASC
       ${limitClause}`
    );
    queriesExecuted += 1;

    // Anti-pattern: N+1 reads + per-row writes + O(N^2) nested .filter()/.find() lookups
    for (const grn of pendingResult.rows) {
      const poLineResult = await pool.query<PoLineRow>(
        `SELECT id, vendor_id, ordered_qty, unit_price, tolerance_pct, warehouse_code, currency
         FROM o2c_po_lines
         WHERE id = $1`,
        [grn.po_line_id]
      );
      queriesExecuted += 1;

      if (poLineResult.rows.length === 0) {
        await pool.query(
          `UPDATE o2c_grn_staging
           SET status = 'DEAD_LETTER',
               error_code = 'PO_LINE_NOT_FOUND',
               error_message = 'Missing referenced PO line',
               processed_at = NOW()
           WHERE id = $1`,
          [grn.id]
        );
        queriesExecuted += 1;
        exceptionCount += 1;
        continue;
      }

      const poLine = poLineResult.rows[0];
      const priorResult = await pool.query<{ total: string }>(
        `SELECT COALESCE(SUM(qty), 0) AS total
         FROM o2c_grn_ledger
         WHERE po_line_id = $1 AND status = 'POSTED'`,
        [grn.po_line_id]
      );
      queriesExecuted += 1;

      // Anti-pattern: nested .filter().find() in-memory lookup inside loop
      const matchingVendorRules = VENDOR_OVERRIDE_CATALOG.filter(
        (rule) => rule.vendor_id === poLine.vendor_id
      );
      const overrideRule = matchingVendorRules.find(
        (rule) => rule.warehouse_code === poLine.warehouse_code
      );

      let effectiveTolerancePct = Number(poLine.tolerance_pct ?? DEFAULT_TOLERANCE_PCT);
      let overrideApplied = false;
      let overrideReason: string | null = null;

      if (
        poLine.warehouse_code === OVERRIDE_WAREHOUSE &&
        poLine.vendor_id === OVERRIDE_VENDOR_ID
      ) {
        effectiveTolerancePct = BLR_OVERRIDE_TOLERANCE_PCT;
        overrideApplied = true;
        overrideReason =
          overrideRule?.reason ?? "Undocumented BLR-02 3PL dock shrinkage tolerance hotfix";
      }

      const orderedQty = Number(poLine.ordered_qty);
      const priorTotal = Number(priorResult.rows[0].total);
      const grnQty = Number(grn.qty);

      const maxAllowed = roundQty(orderedQty * (1.0 + effectiveTolerancePct / 100.0));
      const newTotal = roundQty(priorTotal + grnQty);

      if (newTotal <= maxAllowed) {
        const ledgerInsert = await pool.query<{ id: number }>(
          `INSERT INTO o2c_grn_ledger (
             staging_id, po_line_id, qty, status, override_applied, override_reason, batch_run_id
           )
           VALUES ($1, $2, $3, 'POSTED', $4, $5, $6)
           RETURNING id`,
          [grn.id, grn.po_line_id, grnQty, overrideApplied, overrideReason, batchRunId]
        );
        queriesExecuted += 1;

        const glAmount = roundCurrency(grnQty * Number(poLine.unit_price));
        await pool.query(
          `INSERT INTO o2c_gl_journal_entries (
             grn_ledger_id, po_line_id, account_debit, account_credit, amount, currency, batch_run_id
           )
           VALUES ($1, $2, '1400-INVENTORY', '2100-GRIR', $3, $4, $5)`,
          [ledgerInsert.rows[0].id, grn.po_line_id, glAmount, poLine.currency, batchRunId]
        );
        queriesExecuted += 1;

        await pool.query(
          `UPDATE o2c_grn_staging
           SET status = 'PROCESSED',
               error_code = NULL,
               error_message = NULL,
               processed_at = NOW()
           WHERE id = $1`,
          [grn.id]
        );
        queriesExecuted += 1;
        postedCount += 1;
        if (overrideApplied) {
          overrideCount += 1;
        }
      } else {
        await pool.query(
          `UPDATE o2c_grn_staging
           SET status = 'EXCEPTION_OVER_TOLERANCE',
               error_code = 'TOLERANCE_EXCEEDED',
               error_message = $2,
               processed_at = NOW()
           WHERE id = $1`,
          [
            grn.id,
            `Cumulative qty ${newTotal} exceeds max allowed ${maxAllowed} (tolerance ${effectiveTolerancePct}%)`,
          ]
        );
        queriesExecuted += 1;
        exceptionCount += 1;
      }

      const currentHeap = process.memoryUsage().heapUsed;
      if (currentHeap > peakHeapBytes) {
        peakHeapBytes = currentHeap;
      }
    }

    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
    return {
      batchRunId,
      queriesExecuted,
      elapsedMs: Math.round(elapsedMs * 100) / 100,
      peakHeapMb: Math.round((peakHeapBytes / (1024 * 1024)) * 100) / 100,
      totalPending: pendingResult.rows.length,
      postedCount,
      exceptionCount,
      overrideCount,
    };
  } finally {
    await pool.end();
  }
}

async function main() {
  const args = process.argv.slice(2);
  let databaseUrl = process.env.DATABASE_URL || "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c";
  let batchRunId = "BATCH-BASELINE-001";
  let limit: number | undefined;
  let jsonOutput = false;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--database-url" && args[i + 1]) {
      databaseUrl = args[++i];
    } else if (args[i] === "--batch-run-id" && args[i + 1]) {
      batchRunId = args[++i];
    } else if (args[i] === "--limit" && args[i + 1]) {
      limit = Number(args[++i]);
    } else if (args[i] === "--json") {
      jsonOutput = true;
    }
  }

  const metrics = await reconcilePendingGrns(databaseUrl, batchRunId, limit);
  if (jsonOutput) {
    console.log(JSON.stringify(metrics));
  } else {
    console.log(
      `[legacy-reconcile] batch=${metrics.batchRunId} pending=${metrics.totalPending} ` +
        `posted=${metrics.postedCount} exceptions=${metrics.exceptionCount} overrides=${metrics.overrideCount} ` +
        `queries=${metrics.queriesExecuted} elapsedMs=${metrics.elapsedMs} peakHeapMb=${metrics.peakHeapMb}`
    );
  }
}

const isEntrypoint =
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop() || "");

if (isEntrypoint) {
  main().catch((err) => {
    console.error("Legacy GRN reconciliation failed:", err);
    process.exit(1);
  });
}
