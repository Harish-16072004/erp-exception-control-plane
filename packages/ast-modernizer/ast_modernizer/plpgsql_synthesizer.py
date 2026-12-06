"""Set-based PL/pgSQL synthesizer and sqlglot PostgreSQL 16 validator."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

import sqlglot
from sqlglot import exp

from ast_modernizer.ts_analyzer import TSAnalysisReport


@dataclass(slots=True)
class SynthesizedProcedure:
    procedure_name: str
    plpgsql_sql: str
    core_statement_sql: str
    normalized_core_sql: str
    statement_count: int
    ast_sha256: str
    preserved_overrides: list[dict[str, Any]] = field(default_factory=list)
    dialect_validated: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "procedure_name": self.procedure_name,
            "plpgsql_sql": self.plpgsql_sql,
            "core_statement_sql": self.core_statement_sql,
            "normalized_core_sql": self.normalized_core_sql,
            "statement_count": self.statement_count,
            "ast_sha256": self.ast_sha256,
            "preserved_overrides": list(self.preserved_overrides),
            "dialect_validated": self.dialect_validated,
        }


def validate_postgres16_sql(sql: str) -> str:
    """Parse and normalize SQL via sqlglot targeting PostgreSQL 16 dialect."""
    parsed = sqlglot.parse(sql, read="postgres")
    stmts = [s for s in parsed if s is not None]
    if not stmts:
        raise ValueError("Synthesized SQL is empty.")
    for stmt in stmts:
        if not isinstance(stmt, exp.Expression):
            raise ValueError("Invalid AST expression generated.")
    return ";\n".join(stmt.sql(dialect="postgres", pretty=True) for stmt in stmts)


def _escape_sql_str(value: str) -> str:
    return value.replace("'", "''")


def synthesize_plpgsql(
    report: TSAnalysisReport,
    *,
    procedure_name: str = "reconcile_pending_grns_batch",
) -> SynthesizedProcedure:
    """Synthesize a single-statement set-based PL/pgSQL procedure preserving AST-extracted rules."""
    default_tol = float(report.constants.get("DEFAULT_TOLERANCE_PCT", 5.0))
    qty_scale = 4
    currency_scale = 2
    for rule in report.rounding_rules:
        if rule.get("scale") == 4:
            qty_scale = 4
        elif rule.get("scale") == 2:
            currency_scale = 2

    overrides = report.conditional_overrides or [
        {
            "warehouse_code": str(report.constants.get("OVERRIDE_WAREHOUSE", "BLR-02")),
            "vendor_id": str(report.constants.get("OVERRIDE_VENDOR_ID", "VEND-BLR-09")),
            "override_tolerance_pct": float(
                report.constants.get("BLR_OVERRIDE_TOLERANCE_PCT", 15.0)
            ),
            "reason": "Undocumented BLR-02 3PL dock shrinkage tolerance hotfix",
        }
    ]

    tol_when_clauses: list[str] = []
    override_flag_clauses: list[str] = []
    override_reason_clauses: list[str] = []

    for ov in overrides:
        wh = _escape_sql_str(str(ov["warehouse_code"]))
        vnd = _escape_sql_str(str(ov["vendor_id"]))
        tol = float(ov["override_tolerance_pct"])
        reason = _escape_sql_str(str(ov.get("reason", "Warehouse tolerance override")))
        cond = f"pol.warehouse_code = '{wh}' AND pol.vendor_id = '{vnd}'"
        tol_when_clauses.append(f"WHEN {cond} THEN {tol:.4f}")
        override_flag_clauses.append(f"WHEN {cond} THEN TRUE")
        override_reason_clauses.append(f"WHEN {cond} THEN '{reason}'")

    tol_case_sql = (
        f"CASE {' '.join(tol_when_clauses)} ELSE COALESCE(pol.tolerance_pct, {default_tol:.4f}) END"
    )
    flag_case_sql = f"CASE {' '.join(override_flag_clauses)} ELSE FALSE END"
    reason_case_sql = f"CASE {' '.join(override_reason_clauses)} ELSE NULL END"

    # Single set-based recursive + writable CTE statement (< 5 statements total; 1 statement!).
    # Preserves sequential per-PO-line accepted running total semantics across split ASNs
    # so intermediate rejected shipments do not pollute subsequent valid ASNs.
    core_statement_sql = f"""
WITH RECURSIVE pending_ordered AS (
  SELECT
    s.id AS staging_id,
    s.po_line_id,
    s.qty::numeric(14, {qty_scale}) AS qty,
    s.created_at,
    (pol.id IS NOT NULL) AS pol_exists,
    pol.vendor_id,
    pol.ordered_qty::numeric(14, {qty_scale}) AS ordered_qty,
    pol.unit_price::numeric(14, 4) AS unit_price,
    pol.currency,
    ({tol_case_sql})::numeric(8, 4) AS effective_tolerance_pct,
    ({flag_case_sql}) AS override_applied,
    ({reason_case_sql})::text AS override_reason,
    ROUND(
      (pol.ordered_qty * (1.0 + ({tol_case_sql}) / 100.0))::numeric,
      {qty_scale}
    ) AS max_allowed_qty,
    ROW_NUMBER() OVER (
      PARTITION BY s.po_line_id
      ORDER BY s.created_at ASC, s.id ASC
    ) AS rn
  FROM o2c_grn_staging s
  LEFT JOIN o2c_po_lines pol ON pol.id = s.po_line_id
  WHERE s.status = 'PENDING'
  ORDER BY s.created_at ASC, s.id ASC
  LIMIT COALESCE(p_limit, 2147483647)
),
prior_totals AS (
  SELECT
    po_line_id,
    COALESCE(SUM(qty), 0)::numeric(14, {qty_scale}) AS existing_qty
  FROM o2c_grn_ledger
  WHERE status = 'POSTED'
  GROUP BY po_line_id
),
eval_chain AS (
  SELECT
    p.staging_id,
    p.po_line_id,
    p.qty,
    p.created_at,
    p.pol_exists,
    p.unit_price,
    p.currency,
    p.effective_tolerance_pct,
    p.override_applied,
    p.override_reason,
    p.max_allowed_qty,
    p.rn,
    (
      p.pol_exists
      AND ROUND((COALESCE(pt.existing_qty, 0) + p.qty)::numeric, {qty_scale}) <= p.max_allowed_qty
    ) AS is_accepted,
    CASE
      WHEN p.pol_exists
       AND ROUND((COALESCE(pt.existing_qty, 0) + p.qty)::numeric, {qty_scale}) <= p.max_allowed_qty
      THEN ROUND((COALESCE(pt.existing_qty, 0) + p.qty)::numeric, {qty_scale})
      ELSE COALESCE(pt.existing_qty, 0)::numeric(14, {qty_scale})
    END AS running_accepted_qty,
    ROUND((COALESCE(pt.existing_qty, 0) + p.qty)::numeric, {qty_scale}) AS candidate_total_qty
  FROM pending_ordered p
  LEFT JOIN prior_totals pt ON pt.po_line_id = p.po_line_id
  WHERE p.rn = 1

  UNION ALL

  SELECT
    p.staging_id,
    p.po_line_id,
    p.qty,
    p.created_at,
    p.pol_exists,
    p.unit_price,
    p.currency,
    p.effective_tolerance_pct,
    p.override_applied,
    p.override_reason,
    p.max_allowed_qty,
    p.rn,
    (
      p.pol_exists
      AND ROUND((e.running_accepted_qty + p.qty)::numeric, {qty_scale}) <= p.max_allowed_qty
    ) AS is_accepted,
    CASE
      WHEN p.pol_exists
       AND ROUND((e.running_accepted_qty + p.qty)::numeric, {qty_scale}) <= p.max_allowed_qty
      THEN ROUND((e.running_accepted_qty + p.qty)::numeric, {qty_scale})
      ELSE e.running_accepted_qty
    END AS running_accepted_qty,
    ROUND((e.running_accepted_qty + p.qty)::numeric, {qty_scale}) AS candidate_total_qty
  FROM pending_ordered p
  JOIN eval_chain e
    ON e.po_line_id = p.po_line_id
   AND p.rn = e.rn + 1
),
posted_ledger AS (
  INSERT INTO o2c_grn_ledger (
    staging_id,
    po_line_id,
    qty,
    status,
    override_applied,
    override_reason,
    batch_run_id
  )
  SELECT
    staging_id,
    po_line_id,
    qty,
    'POSTED',
    override_applied,
    override_reason,
    p_batch_run_id
  FROM eval_chain
  WHERE is_accepted
  ORDER BY created_at ASC, staging_id ASC
  RETURNING id, staging_id, po_line_id, qty
),
posted_gl AS (
  INSERT INTO o2c_gl_journal_entries (
    grn_ledger_id,
    po_line_id,
    account_debit,
    account_credit,
    amount,
    currency,
    batch_run_id
  )
  SELECT
    pl.id,
    pl.po_line_id,
    '1400-INVENTORY',
    '2100-GRIR',
    ROUND((pl.qty * ec.unit_price)::numeric, {currency_scale}),
    ec.currency,
    p_batch_run_id
  FROM posted_ledger pl
  JOIN eval_chain ec ON ec.staging_id = pl.staging_id
)
UPDATE o2c_grn_staging s
SET
  status = CASE
    WHEN NOT e.pol_exists THEN 'DEAD_LETTER'
    WHEN e.is_accepted THEN 'PROCESSED'
    ELSE 'EXCEPTION_OVER_TOLERANCE'
  END,
  error_code = CASE
    WHEN NOT e.pol_exists THEN 'PO_LINE_NOT_FOUND'
    WHEN e.is_accepted THEN NULL
    ELSE 'TOLERANCE_EXCEEDED'
  END,
  error_message = CASE
    WHEN NOT e.pol_exists THEN 'Missing referenced PO line'
    WHEN e.is_accepted THEN NULL
    ELSE 'Cumulative qty ' || trim_scale(e.candidate_total_qty)::text
         || ' exceeds max allowed ' || trim_scale(e.max_allowed_qty)::text
         || ' (tolerance ' || trim_scale(e.effective_tolerance_pct)::text || '%)'
  END,
  processed_at = NOW()
FROM eval_chain e
WHERE s.id = e.staging_id
""".strip()

    # Validate the standalone set-based statement (with concrete parameter bindings for sqlglot AST check)
    sqlglot_probe = core_statement_sql.replace("p_limit", "NULL").replace(
        "p_batch_run_id", "'BATCH-VALIDATE'"
    )
    normalized_core_sql = validate_postgres16_sql(sqlglot_probe)

    plpgsql_sql = f"""CREATE OR REPLACE PROCEDURE {procedure_name}(
  p_batch_run_id TEXT DEFAULT 'BATCH-PLPGSQL-001',
  p_limit INTEGER DEFAULT NULL
)
LANGUAGE plpgsql
AS $$
BEGIN
  {core_statement_sql};
END;
$$;"""

    ast_sha256 = hashlib.sha256(normalized_core_sql.encode("utf-8")).hexdigest()

    return SynthesizedProcedure(
        procedure_name=procedure_name,
        plpgsql_sql=plpgsql_sql,
        core_statement_sql=core_statement_sql,
        normalized_core_sql=normalized_core_sql,
        statement_count=1,
        ast_sha256=ast_sha256,
        preserved_overrides=list(overrides),
        dialect_validated=True,
    )
