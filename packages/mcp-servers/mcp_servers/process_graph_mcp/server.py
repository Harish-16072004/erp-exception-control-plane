"""process-graph-mcp: NetworkX Order-to-Cash lineage DAG & undocumented override detector."""

from __future__ import annotations

import os
import time
import uuid
from typing import Any

import networkx as nx
from mcp.server import MCPServer

from mcp_servers.o2c_postgres_mcp.server import O2CPostgresService
from security_boundary.audit_logger import AuditEvent, MCPAuditLogger

mcp = MCPServer("process-graph-mcp")


def build_o2c_dag() -> nx.DiGraph:
    """Construct the canonical Order-to-Cash (O2C) process lineage DAG."""
    g = nx.DiGraph()

    nodes = [
        (
            "SalesOrder",
            {
                "label": "Sales Order",
                "layer": "ERP-SD",
                "artifact": "o2c_po_lines_view",
                "description": "Customer/replenishment order and line tolerance contract.",
            },
        ),
        (
            "OutboundDelivery",
            {
                "label": "Outbound Delivery",
                "layer": "WMS-Logistics",
                "artifact": "o2c_po_lines_view.outbound_delivery_id",
                "description": "Warehouse pick/pack ASN dispatch to 3PL carrier.",
            },
        ),
        (
            "3PL_Webhook",
            {
                "label": "3PL Webhook",
                "layer": "Integration-Gateway",
                "artifact": "POST /api/webhooks/3pl/grn",
                "description": "Inbound GRN_RECEIVED fulfillment event emitter.",
            },
        ),
        (
            "GRN_Ingestion",
            {
                "label": "GRN Ingestion & Reconciliation",
                "layer": "ERP-MM",
                "artifact": "legacy-jobs/reconcile_grns.ts -> o2c_grn_staging",
                "description": "Stages GRN webhooks and reconciles cumulative qty against PO tolerances.",
            },
        ),
        (
            "AP_ThreeWayMatch",
            {
                "label": "AP Three-Way Match",
                "layer": "ERP-FI-AP",
                "artifact": "o2c_ap_invoices_view + o2c_grn_ledger_view",
                "description": "Validates PO, GRN receipt ledger, and vendor invoice alignment.",
            },
        ),
        (
            "GL_Posting",
            {
                "label": "GL Posting",
                "layer": "ERP-FI-GL",
                "artifact": "o2c_gl_journal_entries_view",
                "description": "Posts 1400-INVENTORY / 2100-GRIR accrual journal entries.",
            },
        ),
    ]
    g.add_nodes_from(nodes)

    edges = [
        (
            "SalesOrder",
            "OutboundDelivery",
            {
                "edge_type": "foreign_key",
                "contract": "o2c_po_lines.sales_order_id -> outbound_delivery_id",
                "batch_job": None,
                "expected_rule": "ordered_qty > 0 and tolerance_pct = 5.00",
            },
        ),
        (
            "OutboundDelivery",
            "3PL_Webhook",
            {
                "edge_type": "webhook_contract",
                "contract": "GRN_RECEIVED(webhook_delivery_id, asn_number, po_line_id, qty)",
                "batch_job": "services/mock-3pl-webhook/main.py",
                "expected_rule": "Delivery qty matches dispatched ASN units",
            },
        ),
        (
            "3PL_Webhook",
            "GRN_Ingestion",
            {
                "edge_type": "webhook_contract",
                "contract": "o2c_grn_staging.po_line_id -> o2c_po_lines.id",
                "batch_job": "legacy-jobs/reconcile_grns.ts",
                "expected_rule": "cumulative_qty <= ordered_qty * (1 + tolerance_pct / 100)",
            },
        ),
        (
            "GRN_Ingestion",
            "AP_ThreeWayMatch",
            {
                "edge_type": "batch_job",
                "contract": "o2c_grn_ledger.po_line_id -> o2c_ap_invoices.po_line_id",
                "batch_job": "legacy-jobs/reconcile_grns.ts",
                "expected_rule": "Only POSTED receipts within PO tolerance enter 3-way match",
            },
        ),
        (
            "AP_ThreeWayMatch",
            "GL_Posting",
            {
                "edge_type": "ledger_posting",
                "contract": "o2c_grn_ledger.id -> o2c_gl_journal_entries.grn_ledger_id",
                "batch_job": "reconcile_pending_grns_batch",
                "expected_rule": "Debit 1400-INVENTORY / Credit 2100-GRIR = ROUND(qty * unit_price, 2)",
            },
        ),
    ]
    g.add_edges_from(edges)
    return g


class ProcessGraphService:
    """Provides O2C lineage graph traversal and undocumented SQL/batch override detection."""

    def __init__(
        self,
        postgres_service: O2CPostgresService | None = None,
        audit_logger: MCPAuditLogger | None = None,
    ) -> None:
        self.graph = build_o2c_dag()
        admin_url = os.getenv("DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c")
        self._audit = audit_logger or MCPAuditLogger(database_url=admin_url)
        self._pg = postgres_service or O2CPostgresService(audit_logger=self._audit)

    def get_process_graph(self) -> dict[str, Any]:
        nodes = [
            {"id": node_id, **attrs}
            for node_id, attrs in self.graph.nodes(data=True)
        ]
        edges = [
            {"source": u, "target": v, **attrs}
            for u, v, attrs in self.graph.edges(data=True)
        ]
        return {
            "is_dag": nx.is_directed_acyclic_graph(self.graph),
            "topological_order": list(nx.topological_sort(self.graph)),
            "nodes": nodes,
            "edges": edges,
        }

    def get_upstream_dependencies(
        self, node_id: str, *, trace_id: str | None = None
    ) -> dict[str, Any]:
        trace = trace_id or f"tr-{uuid.uuid4().hex[:12]}"
        start = time.perf_counter()
        if node_id not in self.graph:
            raise ValueError(f"Unknown O2C process node: '{node_id}'")

        ancestors = list(nx.ancestors(self.graph, node_id))
        # Order ancestors topologically
        topo = [n for n in nx.topological_sort(self.graph) if n in ancestors]
        direct_predecessors = list(self.graph.predecessors(node_id))
        incoming_edges = [
            {"source": u, "target": v, **self.graph.edges[u, v]}
            for u, v in self.graph.in_edges(node_id)
        ]
        sub_edges = [
            {"source": u, "target": v, **self.graph.edges[u, v]}
            for u, v in self.graph.subgraph([*topo, node_id]).edges()
        ]
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

        self._audit.record(
            AuditEvent(
                trace_id=trace,
                tool_name="process-graph-mcp.get_upstream_dependencies",
                status="ALLOWED",
                execution_ms=elapsed_ms,
            )
        )

        return {
            "trace_id": trace,
            "node_id": node_id,
            "node_metadata": dict(self.graph.nodes[node_id]),
            "direct_predecessors": direct_predecessors,
            "upstream_nodes": topo,
            "incoming_contracts": incoming_edges,
            "upstream_edges": sub_edges,
            "associated_tables": [
                "o2c_po_lines_view",
                "o2c_grn_staging_view",
                "o2c_grn_ledger_view",
            ],
            "associated_batch_jobs": [
                e["batch_job"] for e in sub_edges if e.get("batch_job")
            ],
        }

    def get_downstream_impact(
        self, node_id: str, *, trace_id: str | None = None
    ) -> dict[str, Any]:
        trace = trace_id or f"tr-{uuid.uuid4().hex[:12]}"
        start = time.perf_counter()
        if node_id not in self.graph:
            raise ValueError(f"Unknown O2C process node: '{node_id}'")

        descendants = list(nx.descendants(self.graph, node_id))
        topo = [n for n in nx.topological_sort(self.graph) if n in descendants]
        outgoing_edges = [
            {"source": u, "target": v, **self.graph.edges[u, v]}
            for u, v in self.graph.subgraph([node_id, *topo]).edges()
        ]
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

        self._audit.record(
            AuditEvent(
                trace_id=trace,
                tool_name="process-graph-mcp.get_downstream_impact",
                status="ALLOWED",
                execution_ms=elapsed_ms,
            )
        )

        return {
            "trace_id": trace,
            "node_id": node_id,
            "downstream_nodes": topo,
            "impacted_edges": outgoing_edges,
        }

    def detect_undocumented_overrides(
        self,
        *,
        po_line_id: int | None = None,
        limit: int = 25,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        """Compare expected DAG transition contracts against PostgreSQL audit mutations & ledger overrides."""
        trace = trace_id or f"tr-{uuid.uuid4().hex[:12]}"
        filter_clause = f"AND m.po_line_id = {int(po_line_id)}" if po_line_id is not None else ""

        audit_sql = f"""
        SELECT
          m.id,
          m.table_name,
          m.record_id,
          m.po_line_id,
          m.actor,
          m.mutation_source,
          m.old_state,
          m.new_state,
          m.reason,
          m.created_at,
          p.vendor_id,
          p.warehouse_code,
          p.tolerance_pct
        FROM o2c_audit_mutations_view m
        LEFT JOIN o2c_po_lines_view p ON p.id = m.po_line_id
        WHERE m.mutation_source IN ('MANUAL_SQL_HOTFIX', 'API_OVERRIDE')
        {filter_clause}
        ORDER BY m.created_at DESC
        LIMIT {max(1, min(int(limit), 100))}
        """
        audit_res = self._pg.execute_readonly_sql(
            audit_sql,
            trace_id=trace,
            tool_name="process-graph-mcp.detect_undocumented_overrides.audit",
        )

        ledger_filter = f"AND l.po_line_id = {int(po_line_id)}" if po_line_id is not None else ""
        ledger_sql = f"""
        SELECT
          l.id AS ledger_id,
          l.po_line_id,
          l.qty,
          l.override_applied,
          l.override_reason,
          p.vendor_id,
          p.warehouse_code,
          p.ordered_qty,
          p.tolerance_pct
        FROM o2c_grn_ledger_view l
        JOIN o2c_po_lines_view p ON p.id = l.po_line_id
        WHERE l.override_applied = TRUE
        {ledger_filter}
        ORDER BY l.id DESC
        LIMIT {max(1, min(int(limit), 100))}
        """
        ledger_res = self._pg.execute_readonly_sql(
            ledger_sql,
            trace_id=trace,
            tool_name="process-graph-mcp.detect_undocumented_overrides.ledger",
        )

        findings: list[dict[str, Any]] = []
        for row in audit_res["rows"]:
            findings.append(
                {
                    "type": "AUDIT_MUTATION_DRIFT",
                    "severity": "HIGH",
                    "dag_edge": "3PL_Webhook -> GRN_Ingestion",
                    "expected_rule": "cumulative_qty <= ordered_qty * (1 + tolerance_pct / 100)",
                    "po_line_id": row.get("po_line_id"),
                    "vendor_id": row.get("vendor_id"),
                    "warehouse_code": row.get("warehouse_code"),
                    "mutation_source": row.get("mutation_source"),
                    "actor": row.get("actor"),
                    "old_state": row.get("old_state"),
                    "new_state": row.get("new_state"),
                    "summary": (
                        f"Vendor {row.get('vendor_id') or 'UNKNOWN'} at warehouse "
                        f"{row.get('warehouse_code') or 'UNKNOWN'} bypassed standard "
                        f"{row.get('tolerance_pct', 5.0)}% tolerance via {row.get('mutation_source')}: "
                        f"{row.get('reason')}"
                    ),
                }
            )

        for row in ledger_res["rows"]:
            findings.append(
                {
                    "type": "LEDGER_OVERRIDE_APPLIED",
                    "severity": "MEDIUM",
                    "dag_edge": "GRN_Ingestion -> AP_ThreeWayMatch",
                    "po_line_id": row.get("po_line_id"),
                    "vendor_id": row.get("vendor_id"),
                    "warehouse_code": row.get("warehouse_code"),
                    "summary": (
                        f"Ledger entry {row.get('ledger_id')} applied override on PO line "
                        f"{row.get('po_line_id')}: {row.get('override_reason')}"
                    ),
                }
            )

        return {
            "trace_id": trace,
            "override_count": len(findings),
            "findings": findings,
            "pii_redactions_count": (
                audit_res["pii_redactions_count"] + ledger_res["pii_redactions_count"]
            ),
        }


_default_service = ProcessGraphService()


@mcp.tool()
def get_upstream_dependencies(node_id: str, trace_id: str | None = None) -> dict[str, Any]:
    """Return upstream O2C DAG dependencies, table contracts, and batch jobs for a node."""
    return _default_service.get_upstream_dependencies(node_id, trace_id=trace_id)


@mcp.tool()
def get_downstream_impact(node_id: str, trace_id: str | None = None) -> dict[str, Any]:
    """Return downstream O2C impact nodes and financial ledger contracts."""
    return _default_service.get_downstream_impact(node_id, trace_id=trace_id)


@mcp.tool()
def detect_undocumented_overrides(
    po_line_id: int | None = None, limit: int = 25, trace_id: str | None = None
) -> dict[str, Any]:
    """Compare expected O2C DAG transitions against PostgreSQL audit mutations to find undocumented overrides."""
    return _default_service.detect_undocumented_overrides(
        po_line_id=po_line_id, limit=limit, trace_id=trace_id
    )


if __name__ == "__main__":
    mcp.run()
