"""incident-vector-mcp: pgvector HNSW semantic search & ingestion with PII redaction."""

from __future__ import annotations

import os
import time
import uuid
from typing import Any

import psycopg
from mcp.server import MCPServer
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from mcp_servers.incident_vector_mcp.embeddings import (
    compute_deterministic_embedding,
    format_pgvector_literal,
)
from security_boundary.audit_logger import AuditEvent, MCPAuditLogger
from security_boundary.pii_redactor import redact_payload

mcp = MCPServer("incident-vector-mcp")


class IncidentVectorService:
    """pgvector HNSW cosine-similarity retrieval and embedding ingestion over IT incidents."""

    def __init__(
        self,
        database_url: str | None = None,
        audit_logger: MCPAuditLogger | None = None,
    ) -> None:
        self._database_url = database_url or os.getenv(
            "DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c"
        )
        self._audit = audit_logger or MCPAuditLogger(database_url=self._database_url)

    def ingest_incident(
        self,
        *,
        incident_id: str,
        service_node: str,
        error_code: str,
        title: str,
        summary: str,
        root_cause: str,
        resolution: str,
        raw_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        doc_text = f"{title} {summary} {root_cause} {error_code} {service_node}"
        vec = compute_deterministic_embedding(doc_text)
        vec_lit = format_pgvector_literal(vec)

        with psycopg.connect(self._database_url) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO incident_embeddings (
                          incident_id, service_node, error_code, title, summary, root_cause, resolution, raw_context, embedding
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::vector)
                        ON CONFLICT (incident_id) DO UPDATE SET
                          service_node = EXCLUDED.service_node,
                          error_code = EXCLUDED.error_code,
                          title = EXCLUDED.title,
                          summary = EXCLUDED.summary,
                          root_cause = EXCLUDED.root_cause,
                          resolution = EXCLUDED.resolution,
                          raw_context = EXCLUDED.raw_context,
                          embedding = EXCLUDED.embedding
                        """,
                        (
                            incident_id,
                            service_node,
                            error_code,
                            title,
                            summary,
                            root_cause,
                            resolution,
                            Jsonb(raw_context or {}),
                            vec_lit,
                        ),
                    )
        return {"incident_id": incident_id, "service_node": service_node, "status": "INGESTED"}

    def search_similar_incidents(
        self,
        query_text: str,
        *,
        top_k: int = 5,
        service_node: str | None = None,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        trace = trace_id or f"tr-{uuid.uuid4().hex[:12]}"
        start = time.perf_counter()

        query_vec = compute_deterministic_embedding(query_text)
        vec_lit = format_pgvector_literal(query_vec)

        node_filter = "WHERE service_node = %s" if service_node else ""
        params: list[Any] = [vec_lit]
        if service_node:
            params.append(service_node)
        params.extend([vec_lit, max(1, min(int(top_k), 20))])

        sql = f"""
        SELECT
          incident_id,
          service_node,
          error_code,
          title,
          summary,
          root_cause,
          resolution,
          raw_context,
          occurred_at,
          ROUND((1 - (embedding <=> %s::vector))::numeric, 4) AS cosine_similarity
        FROM incident_embeddings
        {node_filter}
        ORDER BY embedding <=> %s::vector ASC
        LIMIT %s
        """

        with psycopg.connect(self._database_url, row_factory=dict_row) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = [dict(r) for r in cur.fetchall()]

        for r in rows:
            if hasattr(r.get("occurred_at"), "isoformat"):
                r["occurred_at"] = r["occurred_at"].isoformat()
            if r.get("cosine_similarity") is not None:
                r["cosine_similarity"] = float(r["cosine_similarity"])

        redaction = redact_payload(rows)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

        self._audit.record(
            AuditEvent(
                trace_id=trace,
                tool_name="incident-vector-mcp.search_similar_incidents",
                sanitized_sql="SELECT ... FROM incident_embeddings ORDER BY embedding <=> $vec LIMIT $k",
                pii_redactions_count=redaction.redactions_count,
                status="ALLOWED",
                execution_ms=elapsed_ms,
            )
        )

        return {
            "trace_id": trace,
            "query": query_text,
            "match_count": len(redaction.payload),
            "pii_redactions_count": redaction.redactions_count,
            "matches": redaction.payload,
            "execution_ms": elapsed_ms,
        }


_default_service = IncidentVectorService()


@mcp.tool()
def search_similar_incidents(
    query_text: str,
    top_k: int = 5,
    service_node: str | None = None,
    trace_id: str | None = None,
) -> dict[str, Any]:
    """Semantic HNSW cosine search over historical IT incidents with PII redaction."""
    return _default_service.search_similar_incidents(
        query_text, top_k=top_k, service_node=service_node, trace_id=trace_id
    )


@mcp.tool()
def ingest_incident(
    incident_id: str,
    service_node: str,
    error_code: str,
    title: str,
    summary: str,
    root_cause: str,
    resolution: str,
    raw_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Embed and upsert a historical incident or post-mortem into incident_embeddings."""
    return _default_service.ingest_incident(
        incident_id=incident_id,
        service_node=service_node,
        error_code=error_code,
        title=title,
        summary=summary,
        root_cause=root_cause,
        resolution=resolution,
        raw_context=raw_context,
    )


if __name__ == "__main__":
    mcp.run()
