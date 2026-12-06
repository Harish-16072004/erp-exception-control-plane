"""FastAPI Orchestrator API: 3PL webhook ingestion, agent runtime, SSE streams, and HMAC execution."""

from __future__ import annotations

import json
import os
import uuid
from decimal import Decimal
from pathlib import Path
from typing import Any

import psycopg
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from sse_starlette.sse import EventSourceResponse

from orchestrator_api.agents import AutonomousRefactoringAgent, DiagnosticTriageAgent
from orchestrator_api.schemas import (
    ExecuteApprovalRequest,
    PrepareApprovalRequest,
    ReadonlyQueryRequest,
    RefactorRequest,
    TriageRequest,
    WebhookGRNPayload,
)
from mcp_servers.incident_vector_mcp.server import IncidentVectorService
from mcp_servers.o2c_postgres_mcp.server import O2CPostgresService
from mcp_servers.process_graph_mcp.server import ProcessGraphService
from security_boundary.ast_allowlist import ASTSecurityError, CLSViolationError
from security_boundary.hmac_gate import (
    ActionPayload,
    HMACGate,
    HMACSecurityError,
    IdempotencyConflictError,
    InvalidSignatureError,
    TokenExpiredError,
)
from security_boundary.pii_redactor import redact_payload

load_dotenv()

REPO_ROOT = Path(__file__).resolve().parents[3]
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c")
MCP_HMAC_SECRET = os.getenv("MCP_HMAC_SECRET", "dev-super-secret-change-in-production-32bytes")

app = FastAPI(
    title="ERP Exception Intelligence & Autonomous Modernization Control Plane",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _json_clean(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return float(obj)
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {k: _json_clean(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_json_clean(v) for v in obj]
    return obj


def _get_pg_mcp() -> O2CPostgresService:
    return O2CPostgresService(admin_database_url=os.getenv("DATABASE_URL", DATABASE_URL))


def _get_graph_mcp() -> ProcessGraphService:
    return ProcessGraphService(postgres_service=_get_pg_mcp())


def _get_vector_mcp() -> IncidentVectorService:
    return IncidentVectorService(database_url=os.getenv("DATABASE_URL", DATABASE_URL))


def _get_hmac_gate() -> HMACGate:
    return HMACGate(secret=os.getenv("MCP_HMAC_SECRET", MCP_HMAC_SECRET))


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "orchestrator-api"}


@app.get("/api/overview")
def get_overview() -> dict[str, Any]:
    db_url = os.getenv("DATABASE_URL", DATABASE_URL)
    with psycopg.connect(db_url, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS count FROM o2c_po_lines")
            po_lines = cur.fetchone()["count"]
            cur.execute(
                """
                SELECT status, COUNT(*) AS count
                FROM o2c_grn_staging
                GROUP BY status
                ORDER BY status
                """
            )
            staging_by_status = {r["status"]: r["count"] for r in cur.fetchall()}
            cur.execute("SELECT COUNT(*) AS count FROM o2c_grn_ledger")
            grn_ledger = cur.fetchone()["count"]
            cur.execute("SELECT COUNT(*) AS count FROM o2c_gl_journal_entries")
            gl_entries = cur.fetchone()["count"]
            cur.execute("SELECT COUNT(*) AS count FROM o2c_ap_invoices")
            ap_invoices = cur.fetchone()["count"]
            cur.execute("SELECT COUNT(*) AS count FROM mcp_action_ledger")
            approvals_executed = cur.fetchone()["count"]
            cur.execute(
                """
                SELECT
                  COUNT(*) AS total_calls,
                  COUNT(*) FILTER (WHERE status IN ('BLOCKED_AST', 'BLOCKED_CLS')) AS blocked_calls,
                  COALESCE(SUM(pii_redactions_count), 0) AS total_pii_redactions
                FROM mcp_audit_log
                """
            )
            audit_stats = cur.fetchone()
    return _json_clean(
        {
            "po_lines": po_lines,
            "staging_by_status": staging_by_status,
            "grn_ledger": grn_ledger,
            "gl_entries": gl_entries,
            "ap_invoices": ap_invoices,
            "approvals_executed": approvals_executed,
            "audit_stats": audit_stats,
        }
    )


@app.get("/api/o2c/staging")
def list_staging(
    status: str | None = None,
    limit: int = Query(default=25, ge=1, le=200),
) -> dict[str, Any]:
    return _get_pg_mcp().inspect_grn_staging(status=status, limit=limit)


@app.get("/api/o2c/ledger")
def list_ledger(limit: int = Query(default=30, ge=1, le=200)) -> dict[str, Any]:
    pg_mcp = _get_pg_mcp()
    ledger = pg_mcp.execute_readonly_sql(
        f"""
        SELECT l.id, l.staging_id, l.po_line_id, l.qty, l.status, l.override_applied,
               l.override_reason, l.batch_run_id, l.posted_at, p.po_number, p.vendor_id, p.warehouse_code
        FROM o2c_grn_ledger_view l
        JOIN o2c_po_lines_view p ON p.id = l.po_line_id
        ORDER BY l.id DESC
        LIMIT {limit}
        """,
        tool_name="orchestrator.list_ledger",
    )
    invoices = pg_mcp.execute_readonly_sql(
        f"""
        SELECT id, invoice_number, po_line_id, grn_ledger_id, vendor_id, total_amount, three_way_match_status, issued_at
        FROM o2c_ap_invoices_view
        ORDER BY id DESC
        LIMIT {limit}
        """,
        tool_name="orchestrator.list_invoices",
    )
    journals = pg_mcp.execute_readonly_sql(
        f"""
        SELECT id, grn_ledger_id, po_line_id, account_debit, account_credit, amount, currency, batch_run_id, posted_at
        FROM o2c_gl_journal_entries_view
        ORDER BY id DESC
        LIMIT {limit}
        """,
        tool_name="orchestrator.list_journals",
    )
    return {
        "ledger": ledger["rows"],
        "invoices": invoices["rows"],
        "journals": journals["rows"],
    }


@app.get("/api/o2c/invoices/{invoice_id}/document", response_class=HTMLResponse)
def render_invoice_document(invoice_id: int) -> HTMLResponse:
    """Render an auditable AP Three-Way Match invoice HTML/PDF-preview document."""
    pg_mcp = _get_pg_mcp()
    res = pg_mcp.execute_readonly_sql(
        f"""
        SELECT i.id, i.invoice_number, i.vendor_id, i.total_amount, i.three_way_match_status, i.issued_at,
               p.po_number, p.sales_order_id, p.sku, p.ordered_qty, p.unit_price, p.warehouse_code, p.erp_document_id
        FROM o2c_ap_invoices_view i
        JOIN o2c_po_lines_view p ON p.id = i.po_line_id
        WHERE i.id = {int(invoice_id)}
        """,
        tool_name="orchestrator.render_invoice_document",
    )
    if not res["rows"]:
        raise HTTPException(status_code=404, detail=f"Invoice {invoice_id} not found.")
    inv = res["rows"][0]
    html = f"""<!doctype html>
<html>
<head><title>Invoice {inv['invoice_number']}</title></head>
<body style="font-family: ui-sans-serif, system-ui; padding: 32px; color: #0f172a;">
  <h1>ERP Three-Way Match Invoice: {inv['invoice_number']}</h1>
  <p><strong>Status:</strong> {inv['three_way_match_status']}</p>
  <p><strong>PO Number:</strong> {inv['po_number']} | <strong>Sales Order:</strong> {inv['sales_order_id']}</p>
  <p><strong>Vendor:</strong> {inv['vendor_id']} | <strong>Warehouse:</strong> {inv['warehouse_code']}</p>
  <p><strong>ERP Document ID:</strong> {inv['erp_document_id']}</p>
  <p><strong>SKU:</strong> {inv['sku']} | <strong>Ordered Qty:</strong> {inv['ordered_qty']}</p>
  <h2>Total Matched Amount: ${inv['total_amount']:.2f}</h2>
</body>
</html>"""
    return HTMLResponse(content=html)


@app.post("/api/webhooks/3pl/grn")
def ingest_3pl_webhook(payload: WebhookGRNPayload) -> dict[str, Any]:
    """Ingest a 3PL GRN_RECEIVED webhook, detecting PO mismatches or immediate tolerance breaches."""
    db_url = os.getenv("DATABASE_URL", DATABASE_URL)
    redacted_remarks = redact_payload(payload.grn_remarks).payload

    with psycopg.connect(db_url, row_factory=dict_row) as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, ordered_qty, tolerance_pct, warehouse_code, vendor_id FROM o2c_po_lines WHERE id = %s",
                    (payload.po_line_id,),
                )
                po_line = cur.fetchone()

                if po_line is None:
                    status = "DEAD_LETTER"
                    error_code = "PO_LINE_NOT_FOUND"
                    error_message = f"Referenced PO line {payload.po_line_id} does not exist."
                    cur.execute(
                        """
                        INSERT INTO o2c_grn_staging (
                          webhook_delivery_id, asn_number, po_line_id, qty, warehouse_code,
                          grn_remarks, raw_payload, status, error_code, error_message
                        )
                        VALUES (%s, %s, 1, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (webhook_delivery_id) DO UPDATE SET
                          status = EXCLUDED.status,
                          error_code = EXCLUDED.error_code,
                          error_message = EXCLUDED.error_message
                        RETURNING id, webhook_delivery_id, status, error_code, error_message
                        """,
                        (
                            payload.webhook_delivery_id,
                            payload.asn_number,
                            payload.qty,
                            payload.warehouse_code,
                            payload.grn_remarks,
                            Jsonb(payload.model_dump()),
                            status,
                            error_code,
                            error_message,
                        ),
                    )
                    row = dict(cur.fetchone())
                    return {"accepted": False, "dead_letter": True, "staging": _json_clean(row)}

                cur.execute(
                    "SELECT COALESCE(SUM(qty), 0) AS total FROM o2c_grn_ledger WHERE po_line_id = %s AND status = 'POSTED'",
                    (payload.po_line_id,),
                )
                prior_total = float(cur.fetchone()["total"])
                eff_tol = (
                    15.0
                    if po_line["warehouse_code"] == "BLR-02" and po_line["vendor_id"] == "VEND-BLR-09"
                    else float(po_line["tolerance_pct"])
                )
                max_allowed = float(po_line["ordered_qty"]) * (1.0 + eff_tol / 100.0)
                projected_total = prior_total + float(payload.qty)

                if projected_total > max_allowed:
                    status = "EXCEPTION_OVER_TOLERANCE"
                    error_code = "TOLERANCE_EXCEEDED"
                    error_message = (
                        f"Projected qty {projected_total:.2f} exceeds max allowed {max_allowed:.2f} "
                        f"(tolerance {eff_tol:.1f}%)"
                    )
                else:
                    status = "PENDING"
                    error_code = None
                    error_message = None

                cur.execute(
                    """
                    INSERT INTO o2c_grn_staging (
                      webhook_delivery_id, asn_number, po_line_id, qty, warehouse_code,
                      grn_remarks, raw_payload, status, error_code, error_message
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (webhook_delivery_id) DO UPDATE SET
                      qty = EXCLUDED.qty,
                      status = EXCLUDED.status,
                      error_code = EXCLUDED.error_code,
                      error_message = EXCLUDED.error_message
                    RETURNING id, webhook_delivery_id, asn_number, po_line_id, qty, warehouse_code, status, error_code, error_message
                    """,
                    (
                        payload.webhook_delivery_id,
                        payload.asn_number,
                        payload.po_line_id,
                        payload.qty,
                        payload.warehouse_code,
                        payload.grn_remarks,
                        Jsonb(payload.model_dump()),
                        status,
                        error_code,
                        error_message,
                    ),
                )
                row = dict(cur.fetchone())

    return {
        "accepted": status == "PENDING",
        "dead_letter": status != "PENDING",
        "sanitized_remarks_preview": redacted_remarks,
        "staging": _json_clean(row),
    }


@app.get("/api/graph/o2c")
def get_o2c_graph() -> dict[str, Any]:
    graph_mcp = _get_graph_mcp()
    dag = graph_mcp.get_process_graph()
    overrides = graph_mcp.detect_undocumented_overrides(limit=10)
    return {
        "dag": dag,
        "overrides": overrides,
    }


@app.post("/api/mcp/query")
def run_readonly_mcp_query(req: ReadonlyQueryRequest) -> dict[str, Any]:
    try:
        return _get_pg_mcp().execute_readonly_sql(
            req.sql,
            cls_mode=req.cls_mode,
            tool_name="orchestrator.api.mcp_query",
        )
    except CLSViolationError as exc:
        raise HTTPException(status_code=403, detail=f"CLS Violation: {exc}") from exc
    except ASTSecurityError as exc:
        raise HTTPException(status_code=400, detail=f"Zero-Trust AST Gate Blocked: {exc}") from exc


@app.post("/api/agents/triage")
async def run_diagnostic_triage(req: TriageRequest) -> dict[str, Any]:
    agent = DiagnosticTriageAgent(
        pg_mcp=_get_pg_mcp(),
        graph_mcp=_get_graph_mcp(),
        vector_mcp=_get_vector_mcp(),
    )
    return await agent.run_triage(
        staging_id=req.staging_id,
        webhook_delivery_id=req.webhook_delivery_id,
        query=req.query,
    )


@app.get("/api/agents/triage/stream")
async def stream_diagnostic_triage(
    staging_id: int | None = None,
    webhook_delivery_id: str | None = None,
    query: str | None = None,
) -> EventSourceResponse:
    agent = DiagnosticTriageAgent(
        pg_mcp=_get_pg_mcp(),
        graph_mcp=_get_graph_mcp(),
        vector_mcp=_get_vector_mcp(),
    )

    async def event_generator():
        async for ev in agent.stream_triage(
            staging_id=staging_id,
            webhook_delivery_id=webhook_delivery_id,
            query=query,
        ):
            yield {"event": ev["event"], "data": json.dumps(ev["data"])}

    return EventSourceResponse(event_generator())


@app.post("/api/agents/refactor")
async def run_autonomous_refactor(req: RefactorRequest) -> dict[str, Any]:
    agent = AutonomousRefactoringAgent(
        repo_root=REPO_ROOT,
        hmac_secret=os.getenv("MCP_HMAC_SECRET", MCP_HMAC_SECRET),
    )
    return await agent.run_refactor(
        target_file=req.target_file,
        run_verification=req.run_verification,
        verify_limit=req.verify_limit,
    )


@app.get("/api/agents/refactor/stream")
async def stream_autonomous_refactor(
    target_file: str = "legacy-jobs/reconcile_grns.ts",
    run_verification: bool = True,
    verify_limit: int | None = 250,
) -> EventSourceResponse:
    agent = AutonomousRefactoringAgent(
        repo_root=REPO_ROOT,
        hmac_secret=os.getenv("MCP_HMAC_SECRET", MCP_HMAC_SECRET),
    )

    async def event_generator():
        async for ev in agent.stream_refactor(
            target_file=target_file,
            run_verification=run_verification,
            verify_limit=verify_limit,
        ):
            yield {"event": ev["event"], "data": json.dumps(ev["data"])}

    return EventSourceResponse(event_generator())


@app.post("/api/approvals/prepare")
def prepare_hmac_approval(req: PrepareApprovalRequest) -> dict[str, Any]:
    gate = _get_hmac_gate()
    signed = gate.create_signed_token(
        action_type=req.action_type,
        target_ast_hash=req.target_ast_hash,
        db_branch_id=req.db_branch_id,
        ttl_seconds=req.ttl_seconds,
        idempotency_key=req.idempotency_key,
    )
    return {
        "action_type": signed.payload.action_type,
        "target_ast_hash": signed.payload.target_ast_hash,
        "db_branch_id": signed.payload.db_branch_id,
        "expires_at": signed.payload.expires_at,
        "idempotency_key": signed.payload.idempotency_key,
        "hmac_signature": signed.hmac_signature,
    }


@app.post("/api/approvals/execute")
def execute_hmac_approval(req: ExecuteApprovalRequest) -> dict[str, Any]:
    gate = _get_hmac_gate()
    db_url = os.getenv("DATABASE_URL", DATABASE_URL)
    payload = ActionPayload(
        action_type=req.action_type,
        target_ast_hash=req.target_ast_hash,
        db_branch_id=req.db_branch_id,
        expires_at=req.expires_at,
        idempotency_key=req.idempotency_key,
    )

    def _executor(conn: psycopg.Connection[Any]) -> dict[str, Any]:
        with conn.cursor() as cur:
            if req.action_type == "DEPLOY_PLPGSQL":
                if not req.plpgsql_sql:
                    raise HTTPException(
                        status_code=400, detail="plpgsql_sql is required for DEPLOY_PLPGSQL."
                    )
                cur.execute(req.plpgsql_sql)
                batch_run_id = f"BATCH-DEPLOY-{uuid.uuid4().hex[:8]}"
                if req.run_batch_immediately:
                    cur.execute("CALL reconcile_pending_grns_batch(%s, %s)", (batch_run_id, None))
                cur.execute(
                    "SELECT COUNT(*) FROM o2c_grn_ledger WHERE batch_run_id = %s",
                    (batch_run_id,),
                )
                posted_rows = int(cur.fetchone()[0])
                return {
                    "action_type": req.action_type,
                    "deployed_procedure": "reconcile_pending_grns_batch",
                    "batch_run_id": batch_run_id,
                    "posted_rows": posted_rows,
                    "status": "DEPLOYED_AND_EXECUTED" if req.run_batch_immediately else "DEPLOYED",
                }
            elif req.action_type == "REPLAY_WEBHOOK":
                if req.staging_id is None:
                    raise HTTPException(
                        status_code=400, detail="staging_id is required for REPLAY_WEBHOOK."
                    )
                cur.execute(
                    """
                    UPDATE o2c_grn_staging
                    SET status = 'PENDING', error_code = NULL, error_message = NULL
                    WHERE id = %s
                    RETURNING id, webhook_delivery_id, status
                    """,
                    (req.staging_id,),
                )
                row = cur.fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail=f"Staging row {req.staging_id} not found.")
                return {
                    "action_type": req.action_type,
                    "staging_id": row[0],
                    "webhook_delivery_id": row[1],
                    "new_status": row[2],
                    "status": "REPLAYED_TO_PENDING",
                }
            raise HTTPException(status_code=400, detail=f"Unsupported action_type: {req.action_type}")

    try:
        receipt = gate.execute_idempotent(
            db_url,
            payload,
            req.hmac_signature,
            req.approved_by,
            _executor,
        )
        return receipt
    except InvalidSignatureError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except TokenExpiredError as exc:
        raise HTTPException(status_code=410, detail=str(exc)) from exc
    except IdempotencyConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except HMACSecurityError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/approvals/history")
def list_approval_history(limit: int = Query(default=25, ge=1, le=100)) -> dict[str, Any]:
    db_url = os.getenv("DATABASE_URL", DATABASE_URL)
    with psycopg.connect(db_url, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT idempotency_key, action_type, target_ast_hash, db_branch_id,
                       expires_at, hmac_signature, approved_by, ast_sha256, execution_receipt, executed_at
                FROM mcp_action_ledger
                ORDER BY executed_at DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = [dict(r) for r in cur.fetchall()]
    return {"count": len(rows), "receipts": _json_clean(rows)}


@app.get("/api/audit/logs")
def list_audit_logs(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    db_url = os.getenv("DATABASE_URL", DATABASE_URL)
    with psycopg.connect(db_url, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, trace_id, tool_name, raw_sql, sanitized_sql,
                       pii_redactions_count, cls_blocked, cls_redacted_columns,
                       status, block_reason, execution_ms, created_at
                FROM mcp_audit_log
                ORDER BY id DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = [dict(r) for r in cur.fetchall()]
    return {"count": len(rows), "logs": _json_clean(rows)}
