export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export interface OverviewStats {
  po_lines: number;
  staging_by_status: Record<string, number>;
  grn_ledger: number;
  gl_entries: number;
  ap_invoices: number;
  approvals_executed: number;
  audit_stats: {
    total_calls: number;
    blocked_calls: number;
    total_pii_redactions: number;
  };
}

export interface GraphNode {
  id: string;
  label: string;
  layer: string;
  artifact: string;
  description: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  edge_type: string;
  contract: string;
  batch_job: string | null;
  expected_rule: string;
}

export interface TriageResult {
  trace_id: string;
  failed_staging: Record<string, unknown> | null;
  ledger_context: Record<string, unknown> | null;
  process_lineage: {
    failed_node: string;
    upstream_nodes: string[];
    downstream_nodes: string[];
    responsible_batch_job: string;
    graph: {
      is_dag: boolean;
      topological_order: string[];
      nodes: GraphNode[];
      edges: GraphEdge[];
    };
  };
  undocumented_overrides: Array<Record<string, unknown>>;
  correlated_incidents: Array<Record<string, unknown>>;
  total_pii_redactions: number;
  root_cause_summary: string;
  recommended_action: string;
}

export interface RefactorResult {
  run_id: string;
  target_file: string;
  legacy_source: string;
  ts_analysis: {
    source_path: string;
    line_count: number;
    n_plus_one_loops: Array<{
      pattern_type: string;
      severity: string;
      line: number;
      end_line: number;
      description: string;
      snippet: string;
    }>;
    quadratic_joins: Array<{
      pattern_type: string;
      severity: string;
      line: number;
      end_line: number;
      description: string;
      snippet: string;
    }>;
    constants: Record<string, string | number>;
    conditional_overrides: Array<Record<string, unknown>>;
    rounding_rules: Array<Record<string, unknown>>;
    estimated_queries_per_row: number;
    estimated_queries_50k: number;
  };
  procedure: {
    procedure_name: string;
    plpgsql_sql: string;
    core_statement_sql: string;
    normalized_core_sql: string;
    statement_count: number;
    ast_sha256: string;
    preserved_overrides: Array<Record<string, unknown>>;
    dialect_validated: boolean;
  };
  verification: {
    verification_id: string;
    mode: string;
    baseline_branch_id: string;
    candidate_branch_id: string;
    procedure_name: string;
    ast_sha256: string;
    legacy_queries_executed: number;
    legacy_elapsed_ms: number;
    legacy_peak_heap_mb: number;
    plpgsql_queries_executed: number;
    plpgsql_elapsed_ms: number;
    query_reduction_pct: number;
    speedup_factor: number;
    zero_row_divergence: boolean;
    table_proofs: Array<{
      table_name: string;
      baseline_row_count: number;
      candidate_row_count: number;
      a_except_b_count: number;
      b_except_a_count: number;
      baseline_checksum: number;
      candidate_checksum: number;
      is_equivalent: boolean;
    }>;
    branches_cleaned_up: boolean;
  } | null;
  approval: ApprovalBundle;
}

export interface ApprovalBundle {
  action_type: "DEPLOY_PLPGSQL" | "REPLAY_WEBHOOK";
  target_ast_hash: string;
  db_branch_id: string;
  expires_at: string;
  idempotency_key: string;
  hmac_signature: string;
}

export interface AuditLogEntry {
  id: number;
  trace_id: string;
  tool_name: string;
  raw_sql: string | null;
  sanitized_sql: string | null;
  pii_redactions_count: number;
  cls_blocked: boolean;
  cls_redacted_columns: string[];
  status: string;
  block_reason: string | null;
  execution_ms: number | null;
  created_at: string;
}

export interface ActionLedgerEntry {
  idempotency_key: string;
  action_type: string;
  target_ast_hash: string;
  db_branch_id: string;
  expires_at: string;
  hmac_signature: string;
  approved_by: string;
  ast_sha256: string;
  execution_receipt: Record<string, unknown>;
  executed_at: string;
}

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`API ${res.status}: ${body}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  overview: () => fetchJson<OverviewStats>("/api/overview"),
  graph: () =>
    fetchJson<{
      dag: { is_dag: boolean; topological_order: string[]; nodes: GraphNode[]; edges: GraphEdge[] };
      overrides: { override_count: number; findings: Array<Record<string, unknown>> };
    }>("/api/graph/o2c"),
  staging: (status?: string) =>
    fetchJson<{ rows: Array<Record<string, unknown>>; pii_redactions_count: number }>(
      `/api/o2c/staging${status ? `?status=${encodeURIComponent(status)}` : ""}`
    ),
  ledger: () =>
    fetchJson<{
      ledger: Array<Record<string, unknown>>;
      invoices: Array<Record<string, unknown>>;
      journals: Array<Record<string, unknown>>;
    }>("/api/o2c/ledger"),
  auditLogs: () =>
    fetchJson<{ count: number; logs: AuditLogEntry[] }>("/api/audit/logs?limit=50"),
  approvalHistory: () =>
    fetchJson<{ count: number; receipts: ActionLedgerEntry[] }>("/api/approvals/history?limit=25"),
  simulateWebhook: (payload: Record<string, unknown>) =>
    fetchJson<Record<string, unknown>>("/api/webhooks/3pl/grn", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  runMcpQuery: (sql: string, cls_mode: "rewrite" | "reject" = "rewrite") =>
    fetchJson<Record<string, unknown>>("/api/mcp/query", {
      method: "POST",
      body: JSON.stringify({ sql, cls_mode }),
    }),
  prepareApproval: (body: {
    action_type: "DEPLOY_PLPGSQL" | "REPLAY_WEBHOOK";
    target_ast_hash: string;
    db_branch_id: string;
    ttl_seconds?: number;
  }) =>
    fetchJson<ApprovalBundle>("/api/approvals/prepare", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  executeApproval: (body: {
    action_type: "DEPLOY_PLPGSQL" | "REPLAY_WEBHOOK";
    target_ast_hash: string;
    db_branch_id: string;
    expires_at: string;
    idempotency_key: string;
    hmac_signature: string;
    approved_by: string;
    plpgsql_sql?: string;
    staging_id?: number;
    run_batch_immediately?: boolean;
  }) =>
    fetchJson<Record<string, unknown>>("/api/approvals/execute", {
      method: "POST",
      body: JSON.stringify(body),
    }),
};
