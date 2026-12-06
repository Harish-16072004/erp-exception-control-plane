"""o2c-postgres-mcp: Read-scoped PostgreSQL MCP server gated by sqlglot AST allowlisting & PII redaction."""

from __future__ import annotations

import os
import time
import uuid
from decimal import Decimal
from typing import Any, Literal

import psycopg
from mcp.server import MCPServer
from psycopg.rows import dict_row

from security_boundary.ast_allowlist import (
    ASTSecurityError,
    CLSViolationError,
    validate_and_sanitize_sql,
)
from security_boundary.audit_logger import AuditEvent, MCPAuditLogger
from security_boundary.pii_redactor import redact_payload

mcp = MCPServer("o2c-postgres-mcp")


def _json_safe(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_safe(v) for v in value]
    return value


class O2CPostgresService:
    """Zero-trust read-only SQL execution & O2C inspection service."""

    def __init__(
        self,
        readonly_database_url: str | None = None,
        admin_database_url: str | None = None,
        audit_logger: MCPAuditLogger | None = None,
    ) -> None:
        self._admin_url = admin_database_url or os.getenv(
            "DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c"
        )
        self._readonly_url = readonly_database_url or os.getenv("READONLY_DATABASE_URL") or self._admin_url
        self._audit = audit_logger or MCPAuditLogger(database_url=self._admin_url)

    def execute_readonly_sql(
        self,
        sql: str,
        *,
        trace_id: str | None = None,
        cls_mode: Literal["rewrite", "reject"] = "rewrite",
        tool_name: str = "o2c-postgres-mcp.execute_readonly_sql",
    ) -> dict[str, Any]:
        trace = trace_id or f"tr-{uuid.uuid4().hex[:12]}"
        start = time.perf_counter()

        try:
            validation = validate_and_sanitize_sql(sql, cls_mode=cls_mode)
        except CLSViolationError as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
            self._audit.record(
                AuditEvent(
                    trace_id=trace,
                    tool_name=tool_name,
                    raw_sql=sql,
                    sanitized_sql=None,
                    cls_blocked=True,
                    status="BLOCKED_CLS",
                    block_reason=str(exc),
                    execution_ms=elapsed_ms,
                )
            )
            raise
        except ASTSecurityError as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
            self._audit.record(
                AuditEvent(
                    trace_id=trace,
                    tool_name=tool_name,
                    raw_sql=sql,
                    sanitized_sql=None,
                    cls_blocked=False,
                    status="BLOCKED_AST",
                    block_reason=str(exc),
                    execution_ms=elapsed_ms,
                )
            )
            raise

        rows: list[dict[str, Any]] = []
        with psycopg.connect(self._readonly_url, row_factory=dict_row) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SET TRANSACTION READ ONLY")
                    cur.execute(validation.sanitized_sql)
                    raw_rows = cur.fetchall()
                    rows = [_json_safe(dict(r)) for r in raw_rows]

        redaction = redact_payload(rows)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        status = "REDACTED_CLS" if validation.cls_redacted_columns else "ALLOWED"

        self._audit.record(
            AuditEvent(
                trace_id=trace,
                tool_name=tool_name,
                raw_sql=sql,
                sanitized_sql=validation.sanitized_sql,
                pii_redactions_count=redaction.redactions_count,
                cls_blocked=False,
                cls_redacted_columns=validation.cls_redacted_columns,
                status=status,
                execution_ms=elapsed_ms,
            )
        )

        return {
            "trace_id": trace,
            "sanitized_sql": validation.sanitized_sql,
            "referenced_tables": validation.referenced_tables,
            "cls_redacted_columns": validation.cls_redacted_columns,
            "pii_redactions_count": redaction.redactions_count,
            "row_count": len(redaction.payload),
            "rows": redaction.payload,
            "execution_ms": elapsed_ms,
        }

    def inspect_grn_staging(
        self,
        *,
        staging_id: int | None = None,
        webhook_delivery_id: str | None = None,
        status: str | None = None,
        limit: int = 20,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        filters: list[str] = []
        if staging_id is not None:
            filters.append(f"s.id = {int(staging_id)}")
        if webhook_delivery_id:
            safe_id = webhook_delivery_id.replace("'", "''")
            filters.append(f"s.webhook_delivery_id = '{safe_id}'")
        if status:
            safe_status = status.replace("'", "''")
            filters.append(f"s.status = '{safe_status}'")

        where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
        sql = f"""
        SELECT
          s.id AS staging_id,
          s.webhook_delivery_id,
          s.asn_number,
          s.po_line_id,
          s.qty,
          s.warehouse_code,
          s.status,
          s.error_code,
          s.error_message,
          s.grn_remarks,
          s.raw_payload,
          p.po_number,
          p.sales_order_id,
          p.outbound_delivery_id,
          p.vendor_id,
          p.vendor_name,
          p.ordered_qty,
          p.tolerance_pct,
          p.erp_document_id
        FROM o2c_grn_staging_view s
        JOIN o2c_po_lines_view p ON p.id = s.po_line_id
        {where_clause}
        ORDER BY s.id ASC
        LIMIT {max(1, min(int(limit), 200))}
        """
        return self.execute_readonly_sql(
            sql,
            trace_id=trace_id,
            tool_name="o2c-postgres-mcp.inspect_grn_staging",
        )

    def inspect_po_line_ledger(self, po_line_id: int, *, trace_id: str | None = None) -> dict[str, Any]:
        pid = int(po_line_id)
        po_res = self.execute_readonly_sql(
            f"""
            SELECT id, po_number, sales_order_id, outbound_delivery_id, vendor_id, vendor_name,
                   sku, ordered_qty, unit_price, tolerance_pct, warehouse_code, erp_document_id, status
            FROM o2c_po_lines_view
            WHERE id = {pid}
            """,
            trace_id=trace_id,
            tool_name="o2c-postgres-mcp.inspect_po_line",
        )
        ledger_res = self.execute_readonly_sql(
            f"""
            SELECT id, staging_id, po_line_id, qty, status, override_applied, override_reason, batch_run_id, posted_at
            FROM o2c_grn_ledger_view
            WHERE po_line_id = {pid}
            ORDER BY id ASC
            """,
            trace_id=trace_id,
            tool_name="o2c-postgres-mcp.inspect_grn_ledger",
        )
        staging_res = self.execute_readonly_sql(
            f"""
            SELECT id, webhook_delivery_id, asn_number, qty, warehouse_code, status, error_code, error_message, grn_remarks
            FROM o2c_grn_staging_view
            WHERE po_line_id = {pid}
            ORDER BY created_at ASC, id ASC
            """,
            trace_id=trace_id,
            tool_name="o2c-postgres-mcp.inspect_po_staging",
        )
        return {
            "po_line": po_res["rows"][0] if po_res["rows"] else None,
            "ledger_entries": ledger_res["rows"],
            "staging_entries": staging_res["rows"],
            "pii_redactions_count": (
                po_res["pii_redactions_count"]
                + ledger_res["pii_redactions_count"]
                + staging_res["pii_redactions_count"]
            ),
        }


_default_service = O2CPostgresService()


@mcp.tool()
def execute_readonly_sql(sql: str, trace_id: str | None = None) -> dict[str, Any]:
    """Execute a read-only SQL SELECT against allowlisted o2c_* views with AST & PII guardrails."""
    return _default_service.execute_readonly_sql(sql, trace_id=trace_id)


@mcp.tool()
def inspect_grn_staging(
    staging_id: int | None = None,
    webhook_delivery_id: str | None = None,
    status: str | None = None,
    limit: int = 20,
    trace_id: str | None = None,
) -> dict[str, Any]:
    """Inspect GRN staging queue joined with PO line metadata through the Zero-Trust boundary."""
    return _default_service.inspect_grn_staging(
        staging_id=staging_id,
        webhook_delivery_id=webhook_delivery_id,
        status=status,
        limit=limit,
        trace_id=trace_id,
    )


@mcp.tool()
def inspect_po_line_ledger(po_line_id: int, trace_id: str | None = None) -> dict[str, Any]:
    """Inspect full PO line, staging deliveries, and posted GRN ledger history."""
    return _default_service.inspect_po_line_ledger(po_line_id, trace_id=trace_id)


if __name__ == "__main__":
    mcp.run()
