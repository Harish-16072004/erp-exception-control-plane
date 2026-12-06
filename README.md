# ERP Exception Intelligence & Autonomous Modernization Control Plane

An enterprise AI control plane built on the **Model Context Protocol (MCP)** that connects Order-to-Cash (O2C) PostgreSQL schemas, 3PL fulfillment webhooks, and historical incident memory (`pgvector`) to diagnose cross-system failures, surface undocumented overrides, and safely refactor legacy TypeScript batch jobs into set-based `PL/pgSQL` routines with deterministic equivalence proofs before human-signed deployment.

---

## Overview

Modern ERP workflows routinely break at integration boundaries and batch bottlenecks:

1. **Opaque Cross-System Exceptions:** Failed Goods Receipt Note (GRN) webhooks, split Advance Shipping Notice (ASN) deliveries, and manual warehouse SQL hotfixes are scattered across webhook logs, ticket queues, and ERP tables.
2. **Legacy Batch Bottlenecks:** Application-layer reconciliation loops (e.g., TypeScript `for...of` queries and nested `.filter().find()` lookups) create $N+1$ SQL round-trips and $O(N^2)$ in-memory overhead while hiding business overrides that make manual rewrites risky.

This repository solves both problems end-to-end:

- **Zero-Trust MCP Security Boundary (`packages/security-boundary`):** Enforces `sqlglot` AST `SELECT`-only allowlisting on scoped `o2c_*_view` views, Column-Level Security (CLS) redaction/rejection, checksum-aware Luhn & Verhoeff PII scrubbing, structured MCP audit logging, and HMAC-SHA256 human approval tokens backed by PostgreSQL advisory-locked idempotency.
- **Diagnostic Triage via Specialized MCP Servers (`packages/mcp-servers`):** Combines `o2c-postgres-mcp`, `process-graph-mcp` (NetworkX O2C lineage DAG + audit mutation override detection), and `incident-vector-mcp` (`pgvector` HNSW cosine similarity search).
- **AST Modernization & Equivalence Verification (`packages/ast-modernizer`):** Parses legacy TypeScript with `tree-sitter-typescript`, synthesizes set-based `PL/pgSQL` (`reconcile_pending_grns_batch`) validated by `sqlglot`, and proves `0` row divergence (`EXCEPT ALL` + `hashtextextended` checksums) in parallel across twin database branches (Neon API v2 or local PostgreSQL template clones).
- **FastAPI Orchestrator & Next.js 15 Operator Console (`apps/`):** Streams SSE agent triage and refactoring runs, renders the O2C DAG and side-by-side TS-to-`PL/pgSQL` diff, gates mutations behind HMAC-SHA256 sign-off, and exposes an interactive read-only SQL sandbox, audit log, and AP three-way match invoice viewer.

---

## System Architecture

```text
+-----------------------------------------------------------------------------------+
|                        NEXT.JS 15 OPERATOR CONSOLE (:3000)                        |
|   [Incident Triage Graph]   [Diff & Equivalence Viewer]   [HMAC Approval Gate]    |
|   [Zero-Trust SQL Sandbox, Audit Log & O2C Ledger / AP Invoice Views]             |
+-----------------------------------------+-----------------------------------------+
                                          | REST / SSE
                                          v
+-----------------------------------------------------------------------------------+
|                    FASTAPI ORCHESTRATOR & AGENT RUNTIME (:8000)                   |
|   +---------------------------+               +-------------------------------+   |
|   | Diagnostic Triage Agent   |               | Autonomous Refactoring Agent  |   |
|   +-------------+-------------+               +---------------+---------------+   |
+-----------------|---------------------------------------------|-------------------+
                  |                                             |
                  v                                             v
+-----------------------------------------------------------------------------------+
|                      ZERO-TRUST MCP SECURITY BOUNDARY                             |
|  * sqlglot AST Allowlisting (SELECT-only on o2c_*_view + dangerous fn denylist)   |
|  * Column-Level Security (CLS) on vendor_bank_iban, unit_cost_margin, employee_ssn|
|  * Checksum-Aware PII Redaction (Luhn 13-19 digit & Verhoeff D5 12-digit IDs)     |
|  * HMAC-SHA256 Approval Gate + PostgreSQL Advisory-Locked mcp_action_ledger       |
+-----------------+-----------------------------+---------------+-------------------+
                  |                             |               |
        +---------+---------+         +---------+-----+   +-----+-------------------+
        |                   |         |               |   |                         |
        v                   v         v               v   v                         v
+---------------+  +----------------+ +---------------+ +-----------------------+ +-+---------------+
| Incident MCP  |  | Process Graph  | | O2C Database  | | AST Modernization     | | Twin-Branch     |
| Server        |  | MCP Server     | | MCP Server    | | Engine                | | Verifier        |
| - pgvector    |  | - NetworkX DAG | | - mcp_readonly| | - tree-sitter (TS)    | | - Neon API v2 / |
| - HNSW Cosine |  | - Override Diff| | - o2c_*_view  | | - sqlglot (PL/pgSQL)  | |   PG Templates  |
+---------------+  +----------------+ +---------------+ +-----------------------+ +-----------------+
```

### Core Capabilities

| Component | Package / App | Key Responsibilities |
| :--- | :--- | :--- |
| **Zero-Trust Boundary** | `packages/security-boundary` | `ast_allowlist.py` (`sqlglot` AST + CLS policy), `pii_redactor.py` (Luhn & Verhoeff $D_5$, preserving non-Luhn 16-digit ERP `document_id` keys), `hmac_gate.py` (HMAC-SHA256 signing & replay lock), `audit_logger.py` (`mcp_audit_log`) |
| **MCP Servers** | `packages/mcp-servers` | `o2c_postgres_mcp`, `process_graph_mcp` (6-stage NetworkX O2C DAG + `o2c_audit_mutations_view` override detection), `incident_vector_mcp` (`pgvector` `vector(1536)` HNSW retrieval) |
| **AST Modernizer** | `packages/ast-modernizer` | `ts_analyzer.py` (detects `N+1` DB loops & $O(N^2)$ `.filter().find()` joins, extracts `BLR-02` / `VEND-BLR-09` 15% override), `plpgsql_synthesizer.py` (CTEs + window functions), `neon_verifier.py` (Neon API or `local_twin_db` parity proof) |
| **Orchestrator API** | `apps/orchestrator-api` (+ `apps/orchestrator_api`) | FastAPI webhook ingestion (`POST /api/webhooks/3pl/grn`), SSE agent streams, MCP SQL sandbox, approval prepare/execute endpoints, and AP invoice HTML view |
| **Operator Console** | `apps/web-console` | Next.js 15 App Router + Tailwind CSS dashboard (`IncidentTriageGraph`, `DiffEquivalenceViewer`, `HmacApprovalGate`, `AuditAndLedgerPanel`) |
| **Mock 3PL Emitter** | `services/mock-3pl-webhook` | FastAPI emitter (`:8010`) for `normal`, `split_asn`, `tolerance_breach`, `blr02_override`, and `pii_leak` `GRN_RECEIVED` scenarios |
| **Legacy Baseline** | `legacy-jobs/reconcile_grns.ts` | Intentionally unoptimized TypeScript GRN reconciliation job used as the AST modernization target and benchmark baseline |

---

## Repository Structure

```text
erp-control-plane/
├── apps/
│   ├── orchestrator-api/            # FastAPI orchestrator, agents, SSE streams, and HMAC endpoints
│   ├── orchestrator_api/            # ASGI compatibility entrypoint (apps.orchestrator_api.main:app)
│   └── web-console/                 # Next.js 15 App Router + Tailwind CSS operator console
├── packages/
│   ├── security-boundary/           # sqlglot AST/CLS gate, Luhn/Verhoeff PII redactor, HMAC gate, audit logger
│   ├── mcp-servers/                 # o2c-postgres-mcp, process-graph-mcp, incident-vector-mcp
│   └── ast-modernizer/              # tree-sitter TS analyzer, PL/pgSQL synthesizer, Neon/local twin verifier
├── services/
│   └── mock-3pl-webhook/            # Standalone FastAPI mock 3PL GRN webhook emitter (:8010)
├── db/
│   └── migrations/                  # Ordered PostgreSQL + pgvector DDL, roles, and o2c_*_view views
├── legacy-jobs/
│   └── reconcile_grns.ts            # Legacy TypeScript N+1 / O(N^2) GRN reconciliation baseline
├── scripts/
│   ├── run_migrations.py            # Idempotent SQL migration runner
│   ├── seed_o2c_ledger.py           # Deterministic 50,000+ row O2C seeder with anomalies & PII samples
│   ├── benchmark_50k.py             # 50k-row legacy TS vs PL/pgSQL benchmark & parity runner
│   └── run_e2e_preview.py           # Ephemeral branch_plpgsql_candidate preview + Playwright E2E runner
├── benchmarks/
│   ├── benchmark_report.md          # Generated Markdown benchmark & EXCEPT ALL equivalence report
│   └── benchmark_results.json       # Generated JSON benchmark receipt
├── tests/
│   ├── security-suites/             # pytest suites for AST/CLS, PII redaction, HMAC replay, modernizer, & E2E
│   └── e2e-playwright/              # Playwright browser & API regression suite
├── docker-compose.yml               # pgvector/pgvector:pg16 (:5437) + mock-3pl-webhook (:8010)
├── pyproject.toml                   # uv workspace & pytest/ruff configuration (Python 3.12+)
├── package.json                     # pnpm root scripts
├── pnpm-workspace.yaml              # pnpm workspace (web-console, legacy-jobs, e2e-playwright)
├── .env.example                     # Environment variable template
├── implementation_plan.md           # Phased implementation roadmap & checklist
└── project-documentation.md         # Detailed architecture & security specification
```

---

## Prerequisites

- **Python** `>=3.12` and [**uv**](https://docs.astral.sh/uv/)
- **Node.js** `>=22.0.0` and **pnpm** (`10.6.5` configured in `package.json`)
- **Docker** and **Docker Compose** (runs `pgvector/pgvector:pg16` on port `5437` and `mock-3pl-webhook` on port `8010`)
- *(Optional)* A **Neon** API key and project ID for cloud copy-on-write DB branching (`NEON_API_KEY`, `NEON_PROJECT_ID`). When omitted, the verifier and preview runner automatically use local PostgreSQL template clones (`local_twin_db` mode).

---

## Environment Configuration

Copy the template and adjust values as needed:

```bash
cp .env.example .env
```

| Variable | Default / Example | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | `postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c` | Primary read/write PostgreSQL connection |
| `READONLY_DATABASE_URL` | `postgresql://mcp_readonly:mcp_readonly_secret@localhost:5437/erp_o2c` | Least-privilege role scoped to `o2c_*_view` views |
| `NEON_API_KEY` | *(empty)* | Enables Neon REST API v2 twin branching when set |
| `NEON_PROJECT_ID` | *(empty)* | Target Neon project ID |
| `NEON_BASE_BRANCH_ID` | `main` | Parent Neon branch for verification/preview forks |
| `MCP_HMAC_SECRET` | `dev-super-secret-change-in-production-32bytes` | Signing key for HMAC-SHA256 approval tokens |
| `WEBHOOK_EMITTER_URL` | `http://localhost:8010` | Mock 3PL webhook emitter URL |
| `ORCHESTRATOR_API_URL` | `http://localhost:8000` | FastAPI orchestrator base URL |
| `NEXT_PUBLIC_API_URL` | `http://localhost:8000` | Backend URL consumed by Next.js UI & Playwright |
| `LLM_API_KEY` | *(empty)* | Optional LLM/embedding key (local deterministic engine works without it) |
| `LLM_BASE_URL` | `https://api.openai.com/v1` | Optional OpenAI-compatible base URL |
| `LLM_MODEL` | `gpt-4o-mini` | Optional model identifier |
| `EMBEDDING_DIM` | `1536` | Vector dimension matching `incident_embeddings.embedding` |

---

## Quickstart

### 1. Install dependencies

```bash
uv sync
pnpm install
```

### 2. Start PostgreSQL (`pgvector:pg16`) and the mock 3PL webhook emitter

```bash
docker compose up -d
```

> On first initialization, Postgres automatically applies `db/migrations/*.sql` via `/docker-entrypoint-initdb.d`. To apply migrations idempotently to an existing or remote database, run:
>
> ```bash
> uv run python scripts/run_migrations.py
> ```

### 3. Seed 50,000 O2C / GRN records with anomalies

```bash
uv run python scripts/seed_o2c_ledger.py --rows 50000 --inject-anomalies
```

This populates `o2c_po_lines`, `o2c_grn_staging`, `o2c_grn_ledger`, `o2c_audit_mutations`, and `incident_embeddings` (including split ASN shipments, tolerance breaches, `BLR-02` / `VEND-BLR-09` overrides, and synthetic Luhn/Verhoeff PII alongside safe 16-digit ERP `document_id` keys).

### 4. Start the FastAPI Orchestrator API (`:8000`)

```bash
uv run uvicorn apps.orchestrator_api.main:app --reload --port 8000
```

Interactive OpenAPI docs are available at `http://localhost:8000/docs`.

### 5. Start the Next.js Operator Console (`:3000`)

In a separate terminal:

```bash
pnpm dev:console
```

Open `http://localhost:3000` to use the control plane UI.

*(Optional)* The individual MCP servers also expose stdio MCP entrypoints:

```bash
uv run python -m mcp_servers.o2c_postgres_mcp.server
uv run python -m mcp_servers.process_graph_mcp.server
uv run python -m mcp_servers.incident_vector_mcp.server
```

---

## Testing, Benchmarking & Verification

### Security & Unit Test Suites (`pytest`)

```bash
uv run pytest tests/security-suites/
```

Covers:
- `test_ast_allowlist_and_cls.py`: SQLi/DDL/DML blocking, denied functions, non-`o2c_*_view` rejection, and CLS `rewrite`/`reject` enforcement
- `test_pii_redactor.py`: Luhn & Verhoeff $D_5$ redaction with zero false positives on non-Luhn 16-digit ERP document IDs
- `test_hmac_gate_and_replay.py`: HMAC-SHA256 verification, signature tampering, expiry rejection, and idempotent replay receipts
- `test_ast_modernizer_and_graph.py`: `tree-sitter` anti-pattern detection, `PL/pgSQL` synthesis, NetworkX O2C DAG, and override detection
- `test_orchestrator_and_mcp_e2e.py`: Orchestrator API & MCP integration flows

### TypeScript Typechecks

```bash
pnpm --filter web-console typecheck
pnpm --filter legacy-jobs typecheck
pnpm --filter e2e-playwright typecheck
```

### Legacy Batch Baseline

```bash
pnpm legacy:reconcile
# Or pass arguments directly to legacy-jobs:
pnpm --filter legacy-jobs reconcile --limit 250 --json
```

### Playwright End-to-End Regression

If Chromium is not yet installed for Playwright, install it once:

```bash
pnpm --filter e2e-playwright exec playwright install chromium
```

Run against already-running `:8000` and `:3000` services:

```bash
pnpm test:e2e
```

Or run the self-contained ephemeral preview pipeline (clones an isolated `branch_plpgsql_candidate_preview_*` DB or Neon branch, boots FastAPI + built Next.js, executes Playwright, and cleans up):

```bash
pnpm build:console
uv run python scripts/run_e2e_preview.py
```

### 50,000-Row Benchmark Harness

```bash
uv run python scripts/benchmark_50k.py
```

Pass `--limit <N>` for smaller runs. Results are written to [`benchmarks/benchmark_results.json`](benchmarks/benchmark_results.json) and [`benchmarks/benchmark_report.md`](benchmarks/benchmark_report.md).

**Recorded 50k-Row Benchmark Summary (`local_twin_db` mode):**

| Metric | Legacy TypeScript (`N+1` + $O(N^2)$) | Refactored `PL/pgSQL` (CTE + Window) | Impact |
| :--- | ---: | ---: | :--- |
| **SQL Queries Executed** | `242,162` | `1` | **99.9996% reduction** |
| **Execution Latency** | `429,498.30 ms` | `3,612.08 ms` | **118.91x faster** |
| **Node.js Peak Heap** | `50.40 MB` | `0.00 MB` (in-DB CTE) | Eliminates Node heap spikes |
| **Row Equivalence (`EXCEPT ALL`)** | Baseline | `0` row divergence | Proven across `o2c_grn_ledger` (`47,510`), `o2c_grn_staging` (`50,000`), and `o2c_gl_journal_entries` (`47,510`) |

---

## API Reference

### FastAPI Orchestrator (`:8000`)

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Service health check |
| `GET /api/overview` | Aggregate counts for PO lines, staging statuses, ledger/GL/AP rows, approvals, and audit stats |
| `GET /api/o2c/staging` | Inspect `o2c_grn_staging` joined with PO metadata through `o2c-postgres-mcp` |
| `GET /api/o2c/ledger` | Inspect recent GRN ledger postings, AP invoices, and GL journal entries |
| `GET /api/o2c/invoices/{invoice_id}/document` | Render an HTML Three-Way Match invoice document |
| `POST /api/webhooks/3pl/grn` | Ingest a `GRN_RECEIVED` webhook with PII scrubbing and dead-letter / tolerance checks |
| `GET /api/graph/o2c` | Retrieve the NetworkX O2C DAG and detected undocumented overrides |
| `POST /api/mcp/query` | Execute a read-only SQL `SELECT` gated by `sqlglot` AST allowlisting & CLS (`rewrite` or `reject`) |
| `POST /api/agents/triage` / `GET /api/agents/triage/stream` | Run or SSE-stream the Diagnostic Triage Agent |
| `POST /api/agents/refactor` / `GET /api/agents/refactor/stream` | Run or SSE-stream the Autonomous Refactoring Agent & twin-branch verifier |
| `POST /api/approvals/prepare` | Generate and sign an expiring HMAC-SHA256 approval payload |
| `POST /api/approvals/execute` | Verify HMAC signature & expiry and execute `DEPLOY_PLPGSQL` or `REPLAY_WEBHOOK` idempotently |
| `GET /api/approvals/history` | List executed approvals from `mcp_action_ledger` |
| `GET /api/audit/logs` | List MCP tool audit events, blocks, and PII redaction counts from `mcp_audit_log` |

### Mock 3PL Webhook Emitter (`:8010`)

- `GET /health` — Emitter health check
- `GET /deliveries` — Recent emitted webhook payloads & orchestrator responses
- `POST /emit` — Emit a synthetic `GRN_RECEIVED` webhook (`scenario`: `normal` \| `split_asn` \| `tolerance_breach` \| `blr02_override` \| `pii_leak`)

---

## Additional Documentation

- [Project Architecture & Security Specification](project-documentation.md)
- [Implementation Roadmap](implementation_plan.md)
- [50k-Row Benchmark & Equivalence Report](benchmarks/benchmark_report.md)
