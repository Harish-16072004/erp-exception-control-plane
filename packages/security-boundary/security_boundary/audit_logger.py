"""Structured audit logger for Zero-Trust MCP boundary telemetry."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import psycopg


@dataclass(slots=True)
class AuditEvent:
    trace_id: str
    tool_name: str
    raw_sql: str | None = None
    sanitized_sql: str | None = None
    pii_redactions_count: int = 0
    cls_blocked: bool = False
    cls_redacted_columns: list[str] = field(default_factory=list)
    status: str = "ALLOWED"
    block_reason: str | None = None
    execution_ms: float | None = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "tool_name": self.tool_name,
            "raw_sql": self.raw_sql,
            "sanitized_sql": self.sanitized_sql,
            "pii_redactions_count": self.pii_redactions_count,
            "cls_blocked": self.cls_blocked,
            "cls_redacted_columns": list(self.cls_redacted_columns),
            "status": self.status,
            "block_reason": self.block_reason,
            "execution_ms": self.execution_ms,
            "created_at": self.created_at,
        }


class MCPAuditLogger:
    """Writes structured security-boundary telemetry into mcp_audit_log (with in-memory fallback)."""

    def __init__(self, database_url: str | None = None) -> None:
        self._database_url = database_url if database_url is not None else os.getenv("DATABASE_URL")
        self._memory_buffer: list[AuditEvent] = []

    @property
    def memory_events(self) -> list[AuditEvent]:
        return list(self._memory_buffer)

    def record(self, event: AuditEvent) -> AuditEvent:
        self._memory_buffer.append(event)
        if not self._database_url:
            return event

        try:
            with psycopg.connect(self._database_url, autocommit=True) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO mcp_audit_log (
                          trace_id,
                          tool_name,
                          raw_sql,
                          sanitized_sql,
                          pii_redactions_count,
                          cls_blocked,
                          cls_redacted_columns,
                          status,
                          block_reason,
                          execution_ms
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            event.trace_id,
                            event.tool_name,
                            event.raw_sql,
                            event.sanitized_sql,
                            event.pii_redactions_count,
                            event.cls_blocked,
                            event.cls_redacted_columns,
                            event.status,
                            event.block_reason,
                            event.execution_ms,
                        ),
                    )
        except Exception:
            # Keep memory buffer intact; callers never bypass security checks due to audit sink latency.
            pass
        return event
