"""Unit tests for tree-sitter TS analysis, PL/pgSQL synthesis, and Process Graph DAG."""

from __future__ import annotations

from pathlib import Path

from ast_modernizer.plpgsql_synthesizer import synthesize_plpgsql
from ast_modernizer.ts_analyzer import analyze_typescript_file
from mcp_servers.process_graph_mcp.server import ProcessGraphService
from security_boundary.audit_logger import MCPAuditLogger

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_ts_analyzer_and_plpgsql_synthesizer() -> None:
    report = analyze_typescript_file(REPO_ROOT / "legacy-jobs" / "reconcile_grns.ts")
    assert len(report.n_plus_one_loops) >= 1
    assert len(report.quadratic_joins) >= 1
    assert report.constants["DEFAULT_TOLERANCE_PCT"] == 5.0
    assert report.constants["BLR_OVERRIDE_TOLERANCE_PCT"] == 15.0
    assert len(report.conditional_overrides) >= 1
    assert report.conditional_overrides[0]["warehouse_code"] == "BLR-02"
    assert report.conditional_overrides[0]["vendor_id"] == "VEND-BLR-09"
    assert report.estimated_queries_50k > 100_000

    proc = synthesize_plpgsql(report)
    assert proc.statement_count == 1
    assert proc.dialect_validated is True
    assert "CREATE OR REPLACE PROCEDURE reconcile_pending_grns_batch" in proc.plpgsql_sql
    assert "BLR-02" in proc.plpgsql_sql
    assert "VEND-BLR-09" in proc.plpgsql_sql
    assert len(proc.ast_sha256) == 64


def test_process_graph_dag_traversal() -> None:
    service = ProcessGraphService(audit_logger=MCPAuditLogger(database_url=""))
    dag = service.get_process_graph()
    assert dag["is_dag"] is True
    assert dag["topological_order"] == [
        "SalesOrder",
        "OutboundDelivery",
        "3PL_Webhook",
        "GRN_Ingestion",
        "AP_ThreeWayMatch",
        "GL_Posting",
    ]

    upstream = service.get_upstream_dependencies("GRN_Ingestion")
    assert "SalesOrder" in upstream["upstream_nodes"]
    assert "OutboundDelivery" in upstream["upstream_nodes"]
    assert "3PL_Webhook" in upstream["upstream_nodes"]
    assert "legacy-jobs/reconcile_grns.ts" in upstream["associated_batch_jobs"]

    downstream = service.get_downstream_impact("GRN_Ingestion")
    assert downstream["downstream_nodes"] == ["AP_ThreeWayMatch", "GL_Posting"]
