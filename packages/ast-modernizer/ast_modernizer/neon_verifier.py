"""Neon Serverless Postgres twin-branch orchestration & EXCEPT ALL equivalence prover."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
import psycopg

from ast_modernizer.plpgsql_synthesizer import SynthesizedProcedure


@dataclass(slots=True)
class EquivalenceTableResult:
    table_name: str
    baseline_row_count: int
    candidate_row_count: int
    a_except_b_count: int
    b_except_a_count: int
    baseline_checksum: int
    candidate_checksum: int
    is_equivalent: bool


@dataclass(slots=True)
class VerificationReceipt:
    verification_id: str
    mode: str  # "neon_api" | "local_twin_db"
    baseline_branch_id: str
    candidate_branch_id: str
    procedure_name: str
    ast_sha256: str
    legacy_queries_executed: int
    legacy_elapsed_ms: float
    legacy_peak_heap_mb: float
    plpgsql_queries_executed: int
    plpgsql_elapsed_ms: float
    query_reduction_pct: float
    speedup_factor: float
    zero_row_divergence: bool
    table_proofs: list[EquivalenceTableResult] = field(default_factory=list)
    branches_cleaned_up: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verification_id": self.verification_id,
            "mode": self.mode,
            "baseline_branch_id": self.baseline_branch_id,
            "candidate_branch_id": self.candidate_branch_id,
            "procedure_name": self.procedure_name,
            "ast_sha256": self.ast_sha256,
            "legacy_queries_executed": self.legacy_queries_executed,
            "legacy_elapsed_ms": self.legacy_elapsed_ms,
            "legacy_peak_heap_mb": self.legacy_peak_heap_mb,
            "plpgsql_queries_executed": self.plpgsql_queries_executed,
            "plpgsql_elapsed_ms": self.plpgsql_elapsed_ms,
            "query_reduction_pct": self.query_reduction_pct,
            "speedup_factor": self.speedup_factor,
            "zero_row_divergence": self.zero_row_divergence,
            "table_proofs": [asdict(t) for t in self.table_proofs],
            "branches_cleaned_up": self.branches_cleaned_up,
            "error": self.error,
        }


# Canonical deterministic business-column projections (ignoring wall-clock posted_at / processed_at)
CANONICAL_TABLE_PROJECTIONS: dict[str, str] = {
    "o2c_grn_ledger": (
        "SELECT staging_id, po_line_id, qty, status, override_applied, override_reason, batch_run_id "
        "FROM o2c_grn_ledger ORDER BY id"
    ),
    "o2c_grn_staging": (
        "SELECT id, webhook_delivery_id, po_line_id, qty, warehouse_code, status, error_code "
        "FROM o2c_grn_staging ORDER BY id"
    ),
    "o2c_gl_journal_entries": (
        "SELECT grn_ledger_id, po_line_id, account_debit, account_credit, amount, currency, batch_run_id "
        "FROM o2c_gl_journal_entries ORDER BY id"
    ),
}


class NeonBranchClient:
    """Async Neon REST API v2 client for copy-on-write database branching."""

    def __init__(
        self,
        api_key: str,
        project_id: str,
        base_url: str = "https://console.neon.tech/api/v2",
    ) -> None:
        self.api_key = api_key
        self.project_id = project_id
        self.base_url = base_url.rstrip("/")

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def create_branch(self, name: str, parent_id: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"branch": {"name": name}, "endpoints": [{"type": "read_write"}]}
        if parent_id:
            payload["branch"]["parent_id"] = parent_id
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                f"{self.base_url}/projects/{self.project_id}/branches",
                headers=self._headers(),
                json=payload,
            )
            resp.raise_for_status()
            return resp.json()

    async def get_connection_uri(
        self, branch_id: str, database_name: str = "neondb", role_name: str = "neondb_owner"
    ) -> str:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(
                f"{self.base_url}/projects/{self.project_id}/connection_uri",
                headers=self._headers(),
                params={
                    "branch_id": branch_id,
                    "database_name": database_name,
                    "role_name": role_name,
                },
            )
            resp.raise_for_status()
            return resp.json()["uri"]

    async def delete_branch(self, branch_id: str) -> None:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.delete(
                f"{self.base_url}/projects/{self.project_id}/branches/{branch_id}",
                headers=self._headers(),
            )
            resp.raise_for_status()


def _replace_db_in_url(database_url: str, new_db_name: str) -> str:
    parsed = urlparse(database_url)
    return urlunparse(parsed._replace(path=f"/{new_db_name}"))


def _fetch_canonical_rows_and_checksum(
    database_url: str, table_name: str, query_sql: str
) -> tuple[list[tuple[Any, ...]], int]:
    """Fetch canonical sorted tuples and PostgreSQL hashtextextended deterministic table digest."""
    orderless_sql = query_sql.rsplit("ORDER BY", 1)[0].strip()
    checksum_sql = f"""
    SELECT COALESCE(
      BIT_XOR(hashtextextended(row_to_json(t)::text, 0)),
      0
    )::bigint
    FROM ({orderless_sql}) AS t
    """
    with psycopg.connect(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(query_sql)
            rows = cur.fetchall()
            cur.execute(checksum_sql)
            checksum = int(cur.fetchone()[0] or 0)
    return rows, checksum


def prove_table_equivalence(
    baseline_url: str, candidate_url: str, table_name: str, query_sql: str
) -> EquivalenceTableResult:
    """Compute exact multiset EXCEPT ALL equivalence + hashtextextended checksums across two DBs."""
    from collections import Counter

    base_rows, base_sum = _fetch_canonical_rows_and_checksum(baseline_url, table_name, query_sql)
    cand_rows, cand_sum = _fetch_canonical_rows_and_checksum(candidate_url, table_name, query_sql)

    # Exact multiset difference equivalent to PostgreSQL `A EXCEPT ALL B` and `B EXCEPT ALL A`
    base_counter = Counter(base_rows)
    cand_counter = Counter(cand_rows)
    a_except_b = sum((base_counter - cand_counter).values())
    b_except_a = sum((cand_counter - base_counter).values())

    is_eq = a_except_b == 0 and b_except_a == 0 and base_sum == cand_sum
    return EquivalenceTableResult(
        table_name=table_name,
        baseline_row_count=len(base_rows),
        candidate_row_count=len(cand_rows),
        a_except_b_count=a_except_b,
        b_except_a_count=b_except_a,
        baseline_checksum=base_sum,
        candidate_checksum=cand_sum,
        is_equivalent=is_eq,
    )


def prove_same_instance_except_all(
    database_url: str, schema_a: str, schema_b: str, table_name: str
) -> tuple[int, int]:
    """Run native PostgreSQL `EXCEPT ALL` between two schemas when co-located."""
    proj_cols = {
        "o2c_grn_ledger": "staging_id, po_line_id, qty, status, override_applied, override_reason, batch_run_id",
        "o2c_grn_staging": "id, webhook_delivery_id, po_line_id, qty, warehouse_code, status, error_code",
        "o2c_gl_journal_entries": "grn_ledger_id, po_line_id, account_debit, account_credit, amount, currency, batch_run_id",
    }[table_name]
    with psycopg.connect(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"SELECT COUNT(*) FROM (SELECT {proj_cols} FROM {schema_a}.{table_name} EXCEPT ALL SELECT {proj_cols} FROM {schema_b}.{table_name}) d"
            )
            ab = int(cur.fetchone()[0])
            cur.execute(
                f"SELECT COUNT(*) FROM (SELECT {proj_cols} FROM {schema_b}.{table_name} EXCEPT ALL SELECT {proj_cols} FROM {schema_a}.{table_name}) d"
            )
            ba = int(cur.fetchone()[0])
    return ab, ba


class NeonVerifier:
    """Orchestrates parallel legacy TS vs PL/pgSQL verification on twin branches."""

    def __init__(
        self,
        *,
        database_url: str | None = None,
        neon_api_key: str | None = None,
        neon_project_id: str | None = None,
        neon_base_branch_id: str | None = None,
        repo_root: Path | None = None,
    ) -> None:
        self.database_url = database_url or os.getenv(
            "DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c"
        )
        self.neon_api_key = (neon_api_key or os.getenv("NEON_API_KEY", "")).strip()
        self.neon_project_id = (neon_project_id or os.getenv("NEON_PROJECT_ID", "")).strip()
        self.neon_base_branch_id = (
            neon_base_branch_id or os.getenv("NEON_BASE_BRANCH_ID", "main")
        ).strip()
        self.repo_root = repo_root or Path(__file__).resolve().parents[3]

    def _run_legacy_ts_sync(self, target_url: str, batch_run_id: str, limit: int | None) -> dict[str, Any]:
        legacy_dir = self.repo_root / "legacy-jobs"
        tsx_bin = legacy_dir / "node_modules" / ".bin" / ("tsx.cmd" if os.name == "nt" else "tsx")
        cmd = [
            str(tsx_bin) if tsx_bin.exists() else "npx",
            *([] if tsx_bin.exists() else ["tsx"]),
            "reconcile_grns.ts",
            "--database-url",
            target_url,
            "--batch-run-id",
            batch_run_id,
            "--json",
        ]
        if limit is not None:
            cmd.extend(["--limit", str(limit)])

        proc = subprocess.run(
            cmd,
            cwd=str(legacy_dir),
            capture_output=True,
            text=True,
            timeout=600,
            check=True,
        )
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return json.loads(lines[-1])

    def _run_plpgsql_sync(
        self, target_url: str, procedure: SynthesizedProcedure, batch_run_id: str, limit: int | None
    ) -> dict[str, Any]:
        start = time.perf_counter()
        with psycopg.connect(target_url) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(procedure.plpgsql_sql)
                    cur.execute(
                        f"CALL {procedure.procedure_name}(%s, %s)",
                        (batch_run_id, limit),
                    )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "queriesExecuted": procedure.statement_count,
            "elapsedMs": elapsed_ms,
        }

    def _create_local_twin_branches(self, baseline_db: str, candidate_db: str) -> tuple[str, str]:
        parsed = urlparse(self.database_url)
        source_db = parsed.path.lstrip("/")
        admin_url = _replace_db_in_url(self.database_url, "postgres")
        with psycopg.connect(admin_url, autocommit=True) as conn:
            with conn.cursor() as cur:
                # Terminate other connections to source_db briefly if needed for CREATE DATABASE TEMPLATE
                cur.execute(
                    """
                    SELECT pg_terminate_backend(pid)
                    FROM pg_stat_activity
                    WHERE datname = %s AND pid <> pg_backend_pid()
                    """,
                    (source_db,),
                )
                cur.execute(f'DROP DATABASE IF EXISTS "{baseline_db}"')
                cur.execute(f'DROP DATABASE IF EXISTS "{candidate_db}"')
                cur.execute(f'CREATE DATABASE "{baseline_db}" WITH TEMPLATE "{source_db}"')
                cur.execute(f'CREATE DATABASE "{candidate_db}" WITH TEMPLATE "{source_db}"')
        return (
            _replace_db_in_url(self.database_url, baseline_db),
            _replace_db_in_url(self.database_url, candidate_db),
        )

    def _drop_local_twin_branches(self, baseline_db: str, candidate_db: str) -> None:
        admin_url = _replace_db_in_url(self.database_url, "postgres")
        with psycopg.connect(admin_url, autocommit=True) as conn:
            with conn.cursor() as cur:
                for db_name in (baseline_db, candidate_db):
                    cur.execute(
                        """
                        SELECT pg_terminate_backend(pid)
                        FROM pg_stat_activity
                        WHERE datname = %s AND pid <> pg_backend_pid()
                        """,
                        (db_name,),
                    )
                    cur.execute(f'DROP DATABASE IF EXISTS "{db_name}"')

    async def verify_equivalence(
        self,
        procedure: SynthesizedProcedure,
        *,
        limit: int | None = None,
        cleanup_branches: bool = True,
    ) -> VerificationReceipt:
        """Fork twin branches, run legacy TS & candidate PL/pgSQL in parallel, and prove 0 divergence."""
        verification_id = f"ver-{uuid.uuid4().hex[:10]}"
        batch_run_id = f"BATCH-VERIFY-{verification_id}"
        use_neon = bool(self.neon_api_key and self.neon_project_id)

        baseline_branch_id = f"branch_legacy_baseline_{verification_id}"
        candidate_branch_id = f"branch_plpgsql_candidate_{verification_id}"
        neon_client: NeonBranchClient | None = None
        receipt: VerificationReceipt | None = None
        cleaned_up = False

        try:
            if use_neon:
                neon_client = NeonBranchClient(self.neon_api_key, self.neon_project_id)
                b_resp, c_resp = await asyncio.gather(
                    neon_client.create_branch(baseline_branch_id, parent_id=self.neon_base_branch_id),
                    neon_client.create_branch(candidate_branch_id, parent_id=self.neon_base_branch_id),
                )
                baseline_branch_id = b_resp["branch"]["id"]
                candidate_branch_id = c_resp["branch"]["id"]
                baseline_url, candidate_url = await asyncio.gather(
                    neon_client.get_connection_uri(baseline_branch_id),
                    neon_client.get_connection_uri(candidate_branch_id),
                )
                mode = "neon_api"
            else:
                baseline_url, candidate_url = await asyncio.to_thread(
                    self._create_local_twin_branches, baseline_branch_id, candidate_branch_id
                )
                mode = "local_twin_db"

            # Execute legacy TypeScript and refactored PL/pgSQL in parallel
            ts_metrics, pg_metrics = await asyncio.gather(
                asyncio.to_thread(self._run_legacy_ts_sync, baseline_url, batch_run_id, limit),
                asyncio.to_thread(self._run_plpgsql_sync, candidate_url, procedure, batch_run_id, limit),
            )

            # Prove deterministic 0-row divergence across all target O2C tables
            table_proofs: list[EquivalenceTableResult] = []
            for tbl, query_sql in CANONICAL_TABLE_PROJECTIONS.items():
                proof = await asyncio.to_thread(
                    prove_table_equivalence, baseline_url, candidate_url, tbl, query_sql
                )
                table_proofs.append(proof)

            zero_divergence = all(p.is_equivalent for p in table_proofs)
            legacy_q = int(ts_metrics["queriesExecuted"])
            plpgsql_q = int(pg_metrics["queriesExecuted"])
            reduction_pct = (
                round((1.0 - (plpgsql_q / legacy_q)) * 100.0, 4) if legacy_q > 0 else 0.0
            )
            legacy_ms = float(ts_metrics["elapsedMs"])
            plpgsql_ms = float(pg_metrics["elapsedMs"])
            speedup = round(legacy_ms / max(plpgsql_ms, 0.01), 2)

            receipt = VerificationReceipt(
                verification_id=verification_id,
                mode=mode,
                baseline_branch_id=baseline_branch_id,
                candidate_branch_id=candidate_branch_id,
                procedure_name=procedure.procedure_name,
                ast_sha256=procedure.ast_sha256,
                legacy_queries_executed=legacy_q,
                legacy_elapsed_ms=legacy_ms,
                legacy_peak_heap_mb=float(ts_metrics.get("peakHeapMb", 0.0)),
                plpgsql_queries_executed=plpgsql_q,
                plpgsql_elapsed_ms=plpgsql_ms,
                query_reduction_pct=reduction_pct,
                speedup_factor=speedup,
                zero_row_divergence=zero_divergence,
                table_proofs=table_proofs,
                branches_cleaned_up=False,
            )
        finally:
            if cleanup_branches:
                try:
                    if use_neon and neon_client is not None:
                        await asyncio.gather(
                            neon_client.delete_branch(baseline_branch_id),
                            neon_client.delete_branch(candidate_branch_id),
                            return_exceptions=True,
                        )
                        cleaned_up = True
                    elif not use_neon:
                        await asyncio.to_thread(
                            self._drop_local_twin_branches, baseline_branch_id, candidate_branch_id
                        )
                        cleaned_up = True
                except Exception:
                    cleaned_up = False
            if receipt is not None:
                receipt.branches_cleaned_up = cleaned_up
        assert receipt is not None
        return receipt
