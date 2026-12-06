# Implementation Plan: ERP Exception Intelligence & Autonomous Modernization Control Plane

This document outlines the phased implementation roadmap, architectural milestones, and task-level to-do list for building the **ERP Exception Intelligence & Autonomous Modernization Control Plane**.

---

## 1. Phase Overview

The project is structured into six sequential phases, progressing from core data infrastructure and deterministic security boundaries to MCP diagnostic services, AST-driven refactoring, and the operator console.

| Phase | Focus Area | Primary Deliverables | Exit Criteria |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Foundation & Data Layer | Monorepo scaffold, Docker Compose (`pgvector:pg16`), O2C & MCP schemas, 50k-row seeder, legacy TS batch baseline | Local DB boots cleanly, seeds 50k+ GRN rows with injected anomalies, and runs the legacy N+1 TypeScript job end-to-end |
| **Phase 2** | Zero-Trust MCP Security Boundary | `sqlglot` AST allowlist + CLS policy engine, Luhn/Verhoeff PII redactor, HMAC-SHA256 approval & replay ledger | 100% of DDL/DML and SQLi bypasses rejected; CLS redacts restricted columns; valid order IDs pass PII scrubbing untouched |
| **Phase 3** | Diagnostic MCP Servers | `o2c-postgres-mcp`, `process-graph-mcp` (NetworkX DAG), `incident-vector-mcp` (`pgvector` HNSW) | Diagnostic queries traverse O2C lineage, surface undocumented overrides, and retrieve historical incidents through the security gate |
| **Phase 4** | AST Modernization & Neon Verifier | `tree-sitter` TS anti-pattern analyzer, `PL/pgSQL` synthesizer + `sqlglot` validator, Neon twin-branch prover | Legacy GRN job refactors to $< 5$ SQL statements and proves `0` row divergence (`EXCEPT ALL = 0`) across twin Neon branches |
| **Phase 5** | Orchestrator API & Operator UI | FastAPI agent runtime (SSE + webhook ingestion) and Next.js 15 console (Triage Graph, Diff Viewer, HMAC Gate) | Operators can inspect a failed GRN trace, review the AST/SQL diff, and sign an HMAC approval token from the browser |
| **Phase 6** | Verification, E2E & Benchmarking | Security test suites, Playwright E2E regression against Neon branches, 50k-row performance benchmark report | All security and Playwright suites pass in CI; benchmarks confirm 99.995% query reduction and zero data divergence |

---

## 2. Phase-by-Phase Execution Strategy

### Phase 1 — Foundation & Data Layer (Days 1–3)
Establish the monorepo (`uv` for Python 3.12+, `pnpm` for Node.js 22+) and local `pgvector/pgvector:pg16` environment. Implement the six core PostgreSQL tables (`o2c_po_lines`, `o2c_grn_staging`, `o2c_grn_ledger`, `incident_embeddings`, `mcp_audit_log`, `mcp_action_ledger`), read-only `o2c_*` views, a mock 3PL webhook emitter, and a deterministic 50,000-row seeder with realistic partial-shipment and tolerance anomalies. Implement the intentionally unoptimized TypeScript N+1 batch script to serve as the refactoring baseline.

### Phase 2 — Zero-Trust MCP Security Boundary (Days 4–7)
Build the deterministic middleware layer before exposing any database or webhook tools to an LLM. Implement `sqlglot` AST inspection (`exp.Select`-only enforcement, dangerous function denylist, `o2c_*` table scoping, and Column-Level Security rewrites), checksum-aware Luhn and Verhoeff PII scrubbers, and the HMAC-SHA256 token signer backed by PostgreSQL advisory locks on `mcp_action_ledger`.

### Phase 3 — Specialized MCP Servers (Days 8–12)
Stand up the three JSON-RPC MCP servers—`o2c-postgres-mcp`, `process-graph-mcp`, and `incident-vector-mcp`—routing every query and payload through the Phase 2 security boundary. Encode the full Order-to-Cash NetworkX DAG (`SalesOrder` $\rightarrow$ `OutboundDelivery` $\rightarrow$ `3PL_Webhook` $\rightarrow$ `GRN_Ingestion` $\rightarrow$ `AP_ThreeWayMatch` $\rightarrow$ `GL_Posting`), wire up HNSW cosine similarity search over `incident_embeddings`, and add state-vs-audit comparison logic to detect undocumented overrides.

### Phase 4 — Autonomous AST Refactoring & Verification (Days 13–18)
Build the `tree-sitter-typescript` analyzer to flag N+1 ORM/query loops and $O(N^2)$ nested array joins while extracting business constants and conditional overrides. Pair it with the `PL/pgSQL` synthesizer (CTEs, window functions, bulk upserts) validated via `sqlglot` for PostgreSQL 16. Automate Neon API twin-branch creation (`branch_legacy_baseline` and `branch_plpgsql_candidate`) and deterministic `hashtextextended` / `EXCEPT ALL` equivalence checks.

### Phase 5 — FastAPI Orchestrator & Next.js Console (Days 19–24)
Connect the Diagnostic Triage Agent and Autonomous Refactoring Agent inside FastAPI with webhook ingestion and SSE streaming. Build the Next.js 15 App Router dashboard featuring the interactive Incident Triage Graph, side-by-side TS-to-`PL/pgSQL` Diff & Equivalence Viewer, and the HMAC Approval Gate.

### Phase 6 — Hardening, E2E Regression & Benchmarking (Days 25–28)
Expand automated testing with adversarial security suites (prompt injection, SQLi AST bypass, replay attacks) and Playwright E2E specs running against ephemeral previews pointed at `branch_plpgsql_candidate`. Capture final latency, query-count, and accuracy benchmarks.

---

## 3. Master Implementation To-Do List

### Phase 1: Repository, Infrastructure & Baseline Data
- [ ] Initialize monorepo layout (`apps/web-console`, `apps/orchestrator-api`, `packages/mcp-servers`, `packages/security-boundary`, `packages/ast-modernizer`, `tests/`) with `uv` (Python 3.12+) and `pnpm` (Node.js 22+) workspaces
- [ ] Create `.env.example` with required variables (`DATABASE_URL`, `NEON_API_KEY`, `NEON_PROJECT_ID`, `MCP_HMAC_SECRET`)
- [ ] Configure `docker-compose.yml` with `pgvector/pgvector:pg16` and a mock 3PL webhook emitter service
- [ ] Write SQL migrations for:
  - [ ] `o2c_po_lines`
  - [ ] `o2c_grn_staging`
  - [ ] `o2c_grn_ledger`
  - [ ] `incident_embeddings` (with `vector(1536)` HNSW cosine index)
  - [ ] `mcp_audit_log`
  - [ ] `mcp_action_ledger`
- [ ] Create restricted `o2c_*` read-only PostgreSQL views for agent query scoping
- [ ] Build `scripts/seed_o2c_ledger.py` supporting `--rows 50000 --inject-anomalies` (split ASN shipments, tolerance breaches, undocumented warehouse overrides, synthetic Luhn/Verhoeff strings in remarks)
- [ ] Implement the legacy TypeScript N+1 GRN reconciliation batch job as the modernization target and performance baseline

### Phase 2: Zero-Trust MCP Security Boundary (`packages/security-boundary/`)
- [ ] Implement `ast_allowlist.py` using `sqlglot`:
  - [ ] Enforce `exp.Select`-only AST root and reject `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRUNCATE`, `COPY`, and `GRANT` nodes
  - [ ] Block system/network functions (`pg_sleep`, `pg_read_file`, `dblink`, `lo_import`)
  - [ ] Walk `exp.Table` nodes and restrict access strictly to allowlisted `o2c_*` views
  - [ ] Implement Column-Level Security (CLS) policy manifest to reject or rewrite restricted `exp.Column` references (`vendor_bank_iban`, `unit_cost_margin`, `employee_ssn`) to `'***REDACTED_BY_CLS***'`
- [ ] Implement `pii_redactor.py`:
  - [ ] Build Luhn checksum scanner for 13–19 digit sequences while preserving non-Luhn 16-digit ERP `document_id` keys
  - [ ] Build Verhoeff $D_5$ checksum scanner for 12-digit identifiers, replacing matches with `[REDACTED_VERHOEFF_ID]`
- [ ] Implement `hmac_gate.py`:
  - [ ] Canonicalize and sign mutation payloads (`action_type`, `target_ast_hash`, `db_branch_id`, `expires_at`, `idempotency_key`) using HMAC-SHA256
  - [ ] Enforce signature verification, expiry validation, and PostgreSQL advisory-locked inserts into `mcp_action_ledger` so duplicate retries return cached execution receipts
- [ ] Wire structured audit logging into `mcp_audit_log` (`trace_id`, `tool_name`, `sanitized_sql`, `pii_redactions_count`, `cls_blocked`)

### Phase 3: Specialized MCP Servers (`packages/mcp-servers/`)
- [ ] **`o2c-postgres-mcp`:**
  - [ ] Expose read-scoped SQL inspection and ledger state tools wrapped in `ast_allowlist.py` and `pii_redactor.py`
- [ ] **`process-graph-mcp`:**
  - [ ] Model the O2C directed acyclic graph in NetworkX (`SalesOrder` $\rightarrow$ `OutboundDelivery` $\rightarrow$ `3PL_Webhook` $\rightarrow$ `GRN_Ingestion` $\rightarrow$ `AP_ThreeWayMatch` $\rightarrow$ `GL_Posting`) with foreign-key, webhook contract, and batch-job edge metadata
  - [ ] Expose `get_upstream_dependencies` and downstream impact traversal tools
  - [ ] Implement undocumented override detection by comparing expected DAG state transitions against PostgreSQL audit mutations
- [ ] **`incident-vector-mcp`:**
  - [ ] Build embedding ingestion pipeline for historical IT incidents, stack traces, and post-mortems into `incident_embeddings`
  - [ ] Expose cosine-similarity semantic retrieval tool with PII redaction on returned notes and payloads

### Phase 4: AST Modernization Engine & Neon Verifier (`packages/ast-modernizer/`)
- [ ] **`ts_analyzer.py`:**
  - [ ] Configure `tree-sitter-typescript` queries to detect `for...of` and `Promise.all(items.map(...))` loops containing `prisma.*`, `knex`, or `pool.query` calls
  - [ ] Detect $O(N^2)$ nested `.filter()` / `.find()` in-memory joins
  - [ ] Extract business constants, tolerance formulas, conditional overrides, and rounding rules from AST nodes
- [ ] **`plpgsql_synthesizer.py`:**
  - [ ] Synthesize set-based `PL/pgSQL` procedures using CTEs, window functions (`SUM() OVER (PARTITION BY ...)`), and bulk `INSERT ... ON CONFLICT DO UPDATE`
  - [ ] Validate and normalize generated SQL against the PostgreSQL 16 dialect via `sqlglot`
- [ ] **`neon_verifier.py`:**
  - [ ] Integrate Neon API to fork copy-on-write twin branches (`branch_legacy_baseline` and `branch_plpgsql_candidate`) from a 50k+ row snapshot
  - [ ] Execute legacy TS script and candidate `PL/pgSQL` procedure in parallel against their respective branches
  - [ ] Run deterministic table checksums (`hashtextextended`) and bidirectional `EXCEPT ALL` diffs across `grn_ledger`, `grn_staging`, and `gl_journal_entries`, asserting `0` row divergence
  - [ ] Implement automatic branch cleanup and verification receipt generation

### Phase 5: FastAPI Orchestrator & Next.js Operator Console (`apps/`)
- [ ] **`apps/orchestrator-api` (FastAPI):**
  - [ ] Implement 3PL webhook ingestion endpoint (`GRN_RECEIVED` and dead-letter payload capture)
  - [ ] Build Diagnostic Triage Agent loop connecting all three MCP servers to produce deterministic root-cause traces
  - [ ] Build Autonomous Refactoring Agent workflow connecting `ts_analyzer`, `plpgsql_synthesizer`, and `neon_verifier`
  - [ ] Expose SSE streaming endpoints for real-time agent reasoning, tool audit events, and verification progress
  - [ ] Expose HMAC approval submission and idempotent execution endpoints for deploying `PL/pgSQL` routines or replaying dead-letter webhooks
- [ ] **`apps/web-console` (Next.js 15 App Router + Tailwind CSS):**
  - [ ] Build **Incident Triage Graph** view rendering the NetworkX O2C lineage, highlighted failure nodes, correlated past incidents, and detected overrides
  - [ ] Build **Diff & Equivalence Viewer** displaying side-by-side legacy TypeScript vs. refactored `PL/pgSQL`, query-count deltas, and Neon `EXCEPT ALL` proof results
  - [ ] Build **HMAC Approval Gate** UI showing canonical action metadata, AST SHA-256 hash, expiration countdown, and one-click signed sign-off with execution receipt history
  - [ ] Add live MCP security audit log viewer showing blocked queries, CLS redactions, and PII scrub counts

### Phase 6: Security Testing, Playwright E2E & Benchmarking (`tests/`)
- [ ] **`tests/security-suites/` (`pytest`):**
  - [ ] Add SQL injection and `sqlglot` AST bypass attempts (stacked queries, CTE write attempts, denied functions, non-`o2c_*` tables)
  - [ ] Add CLS bypass tests (aliases, subqueries, `WHERE` clause probing on restricted columns)
  - [ ] Add Luhn/Verhoeff redaction tests verifying true-positive scrubbing and zero false-positive redaction on 16-digit ERP order IDs
  - [ ] Add HMAC tampering, expired token, and concurrent idempotent replay attack tests
- [ ] **`tests/e2e-playwright/`:**
  - [ ] Configure ephemeral preview environment pointing Next.js + FastAPI at `branch_plpgsql_candidate`
  - [ ] Write E2E specs verifying failed GRN ingestion, triage graph rendering, diff review, HMAC approval execution, downstream UI ledger views, invoice PDFs, and webhook acknowledgments
- [ ] **Benchmarking:**
  - [ ] Run 50,000-row benchmark suite comparing legacy TypeScript vs. refactored `PL/pgSQL` (query count, execution latency, memory footprint, and `0`-row parity) and document results