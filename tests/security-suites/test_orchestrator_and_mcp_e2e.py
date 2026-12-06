"""Integration tests for MCP servers, Neon twin-branch verifier, and FastAPI Orchestrator."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient

from ast_modernizer.neon_verifier import NeonVerifier
from ast_modernizer.plpgsql_synthesizer import synthesize_plpgsql
from ast_modernizer.ts_analyzer import analyze_typescript_file
from mcp_servers.incident_vector_mcp.server import IncidentVectorService
from mcp_servers.o2c_postgres_mcp.server import O2CPostgresService
from mcp_servers.process_graph_mcp.server import ProcessGraphService
from orchestrator_api.main import app
from security_boundary.ast_allowlist import CLSViolationError, StatementNotAllowedError
from security_boundary.pii_redactor import VERHOEFF_PLACEHOLDER

REPO_ROOT = Path(__file__).resolve().parents[2]
DB_URL = os.getenv("DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c")


def _db_ready() -> bool:
    try:
        with psycopg.connect(DB_URL, connect_timeout=1) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM o2c_po_lines")
                count = int(cur.fetchone()[0])
        return count > 0
    except Exception:
        return False


@pytest.mark.skipif(not _db_ready(), reason="PostgreSQL O2C database is not seeded/running.")
def test_mcp_servers_live_postgres_audit_and_redaction() -> None:
    pg_mcp = O2CPostgresService(admin_database_url=DB_URL)

    # 1. CLS rewrite and PII redaction on staging + PO view
    res = pg_mcp.execute_readonly_sql(
        "SELECT s.id, s.grn_remarks, p.vendor_bank_iban, p.erp_document_id "
        "FROM o2c_grn_staging_view s JOIN o2c_po_lines_view p ON p.id = s.po_line_id "
        "WHERE s.id = 1"
    )
    assert res["row_count"] == 1
    row = res["rows"][0]
    assert row["vendor_bank_iban"] == "***REDACTED_BY_CLS***"
    assert VERHOEFF_PLACEHOLDER in row["grn_remarks"]
    assert res["pii_redactions_count"] >= 1

    # 2. Blocked query writes BLOCKED_AST to mcp_audit_log
    trace_id = f"trace-blk-{uuid.uuid4().hex[:8]}"
    with pytest.raises(StatementNotAllowedError):
        pg_mcp.execute_readonly_sql("DROP TABLE o2c_po_lines", trace_id=trace_id)

    with pytest.raises(CLSViolationError):
        pg_mcp.execute_readonly_sql(
            "SELECT id FROM o2c_po_lines_view WHERE employee_ssn = '999-10-1000'",
            trace_id=trace_id,
        )

    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT status FROM mcp_audit_log WHERE trace_id = %s ORDER BY id ASC",
                (trace_id,),
            )
            statuses = [r[0] for r in cur.fetchall()]
    assert statuses == ["BLOCKED_AST", "BLOCKED_CLS"]

    # 3. Process Graph override detection against o2c_audit_mutations_view
    graph_mcp = ProcessGraphService(postgres_service=pg_mcp)
    overrides = graph_mcp.detect_undocumented_overrides()
    assert overrides["override_count"] >= 1
    assert any("BLR-02" in f["summary"] for f in overrides["findings"])

    # 4. pgvector HNSW incident search with PII redaction
    vec_mcp = IncidentVectorService(database_url=DB_URL)
    matches = vec_mcp.search_similar_incidents("split ASN partial shipment tolerance exceeded")
    assert matches["match_count"] >= 1
    assert matches["pii_redactions_count"] >= 1
    serialized = str(matches["matches"])
    assert "499118665246" not in serialized
    assert "4532015112830366" not in serialized


@pytest.mark.skipif(not _db_ready(), reason="PostgreSQL O2C database is not seeded/running.")
async def test_twin_branch_equivalence_proves_zero_divergence() -> None:
    report = analyze_typescript_file(REPO_ROOT / "legacy-jobs" / "reconcile_grns.ts")
    proc = synthesize_plpgsql(report)
    verifier = NeonVerifier(database_url=DB_URL, repo_root=REPO_ROOT)

    receipt = await verifier.verify_equivalence(proc, limit=250, cleanup_branches=True)
    assert receipt.zero_row_divergence is True
    assert receipt.branches_cleaned_up is True
    assert receipt.plpgsql_queries_executed == 1
    assert receipt.legacy_queries_executed > 500
    assert receipt.query_reduction_pct > 99.0
    for proof in receipt.table_proofs:
        assert proof.a_except_b_count == 0
        assert proof.b_except_a_count == 0
        assert proof.baseline_checksum == proof.candidate_checksum


@pytest.mark.skipif(not _db_ready(), reason="PostgreSQL O2C database is not seeded/running.")
def test_fastapi_orchestrator_triage_refactor_and_approval_api() -> None:
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    ov = client.get("/api/overview")
    assert ov.status_code == 200
    assert ov.json()["po_lines"] > 0

    # Diagnostic triage endpoint
    triage_resp = client.post("/api/agents/triage", json={"staging_id": 1})
    assert triage_resp.status_code == 200
    triage_data = triage_resp.json()["result"]
    assert triage_data["process_lineage"]["failed_node"] == "GRN_Ingestion"
    assert len(triage_data["correlated_incidents"]) >= 1

    # Refactor without re-running twin verification for rapid API contract validation
    ref_resp = client.post(
        "/api/agents/refactor",
        json={"target_file": "legacy-jobs/reconcile_grns.ts", "run_verification": False},
    )
    assert ref_resp.status_code == 200
    ref_data = ref_resp.json()["result"]
    approval = ref_data["approval"]
    plpgsql_sql = ref_data["procedure"]["plpgsql_sql"]

    # Execute HMAC approval (deploy procedure without running full 50k immediately here)
    exec_resp = client.post(
        "/api/approvals/execute",
        json={
            **approval,
            "approved_by": "pytest-operator",
            "plpgsql_sql": plpgsql_sql,
            "run_batch_immediately": False,
        },
    )
    assert exec_resp.status_code == 200
    assert exec_resp.json()["idempotent_replay"] is False

    # Replay same approval -> cached receipt
    replay_resp = client.post(
        "/api/approvals/execute",
        json={
            **approval,
            "approved_by": "pytest-operator",
            "plpgsql_sql": plpgsql_sql,
            "run_batch_immediately": False,
        },
    )
    assert replay_resp.status_code == 200
    assert replay_resp.json()["idempotent_replay"] is True
