"""Pydantic schemas for the FastAPI Orchestrator API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class WebhookGRNPayload(BaseModel):
    event_type: str = "GRN_RECEIVED"
    webhook_delivery_id: str
    asn_number: str | None = None
    po_line_id: int
    qty: float
    warehouse_code: str = "MUM-01"
    grn_remarks: str = ""
    scenario: str | None = None
    emitted_at: str | None = None


class TriageRequest(BaseModel):
    staging_id: int | None = None
    webhook_delivery_id: str | None = None
    query: str | None = None


class RefactorRequest(BaseModel):
    target_file: str = "legacy-jobs/reconcile_grns.ts"
    run_verification: bool = True
    verify_limit: int | None = 250


class PrepareApprovalRequest(BaseModel):
    action_type: Literal["DEPLOY_PLPGSQL", "REPLAY_WEBHOOK"]
    target_ast_hash: str
    db_branch_id: str = "branch_plpgsql_candidate"
    ttl_seconds: int = Field(default=900, ge=10, le=86400)
    idempotency_key: str | None = None


class ExecuteApprovalRequest(BaseModel):
    action_type: Literal["DEPLOY_PLPGSQL", "REPLAY_WEBHOOK"]
    target_ast_hash: str
    db_branch_id: str
    expires_at: str
    idempotency_key: str
    hmac_signature: str
    approved_by: str = "ops-lead@enterprise.local"
    plpgsql_sql: str | None = None
    staging_id: int | None = None
    run_batch_immediately: bool = True


class ReadonlyQueryRequest(BaseModel):
    sql: str
    cls_mode: Literal["rewrite", "reject"] = "rewrite"
