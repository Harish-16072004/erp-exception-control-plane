-- Phase 1: Incident pgvector memory & MCP Zero-Trust audit/action ledgers

CREATE TABLE IF NOT EXISTS incident_embeddings (
  id BIGSERIAL PRIMARY KEY,
  incident_id VARCHAR(64) NOT NULL UNIQUE,
  service_node VARCHAR(64) NOT NULL,
  error_code VARCHAR(64),
  title VARCHAR(256) NOT NULL,
  summary TEXT NOT NULL,
  root_cause TEXT NOT NULL,
  resolution TEXT NOT NULL,
  raw_context JSONB NOT NULL DEFAULT '{}'::jsonb,
  embedding vector(1536) NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incident_embeddings_hnsw
  ON incident_embeddings
  USING hnsw (embedding vector_cosine_ops);

CREATE INDEX IF NOT EXISTS idx_incident_embeddings_node
  ON incident_embeddings (service_node);

CREATE TABLE IF NOT EXISTS mcp_audit_log (
  id BIGSERIAL PRIMARY KEY,
  trace_id VARCHAR(64) NOT NULL,
  tool_name VARCHAR(128) NOT NULL,
  raw_sql TEXT,
  sanitized_sql TEXT,
  pii_redactions_count INTEGER NOT NULL DEFAULT 0,
  cls_blocked BOOLEAN NOT NULL DEFAULT FALSE,
  cls_redacted_columns TEXT[] NOT NULL DEFAULT '{}',
  status VARCHAR(32) NOT NULL DEFAULT 'ALLOWED',
  block_reason TEXT,
  execution_ms NUMERIC(10, 3),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mcp_audit_log_trace ON mcp_audit_log (trace_id);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_log_created ON mcp_audit_log (created_at DESC);

CREATE TABLE IF NOT EXISTS mcp_action_ledger (
  idempotency_key VARCHAR(128) PRIMARY KEY,
  action_type VARCHAR(64) NOT NULL,
  target_ast_hash VARCHAR(64) NOT NULL,
  db_branch_id VARCHAR(128) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  hmac_signature VARCHAR(128) NOT NULL,
  approved_by VARCHAR(128) NOT NULL,
  ast_sha256 VARCHAR(64) NOT NULL,
  execution_receipt JSONB NOT NULL DEFAULT '{}'::jsonb,
  executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mcp_action_ledger_executed ON mcp_action_ledger (executed_at DESC);
