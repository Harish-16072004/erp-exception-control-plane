"""Ephemeral preview environment runner for Playwright E2E regression against branch_plpgsql_candidate.

Clones/forks an isolated `branch_plpgsql_candidate` database, boots FastAPI Orchestrator +
Next.js Control Console pointed at that branch, executes Playwright E2E specs, and cleans up.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import httpx
import psycopg
from dotenv import load_dotenv

from ast_modernizer.neon_verifier import NeonBranchClient

REPO_ROOT = Path(__file__).resolve().parent.parent


def _replace_db(url: str, db_name: str) -> str:
    parsed = urlparse(url)
    return urlunparse(parsed._replace(path=f"/{db_name}"))


def _wait_for_http(url: str, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(url, timeout=2.0)
            if resp.status_code < 500:
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise TimeoutError(f"Timed out waiting for {url}")


async def _setup_preview_branch(base_db_url: str) -> tuple[str, str, bool, str]:
    neon_key = os.getenv("NEON_API_KEY", "").strip()
    neon_project = os.getenv("NEON_PROJECT_ID", "").strip()
    neon_parent = os.getenv("NEON_BASE_BRANCH_ID", "main").strip()
    branch_name = f"branch_plpgsql_candidate_preview_{int(time.time())}"

    if neon_key and neon_project:
        client = NeonBranchClient(neon_key, neon_project)
        created = await client.create_branch(branch_name, parent_id=neon_parent)
        branch_id = created["branch"]["id"]
        uri = await client.get_connection_uri(branch_id)
        return uri, uri, True, branch_id

    parsed = urlparse(base_db_url)
    source_db = parsed.path.lstrip("/")
    admin_url = _replace_db(base_db_url, "postgres")
    with psycopg.connect(admin_url, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE datname = %s AND pid <> pg_backend_pid()
                """,
                (source_db,),
            )
            cur.execute(f'DROP DATABASE IF EXISTS "{branch_name}"')
            cur.execute(f'CREATE DATABASE "{branch_name}" WITH TEMPLATE "{source_db}"')
    branch_url = _replace_db(base_db_url, branch_name)
    return branch_url, branch_url, False, branch_name


async def _teardown_preview_branch(base_db_url: str, is_neon: bool, branch_id: str) -> None:
    if is_neon:
        client = NeonBranchClient(os.environ["NEON_API_KEY"], os.environ["NEON_PROJECT_ID"])
        await client.delete_branch(branch_id)
        return

    admin_url = _replace_db(base_db_url, "postgres")
    with psycopg.connect(admin_url, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE datname = %s AND pid <> pg_backend_pid()
                """,
                (branch_id,),
            )
            cur.execute(f'DROP DATABASE IF EXISTS "{branch_id}"')


def main() -> int:
    load_dotenv(REPO_ROOT / ".env")
    base_db_url = os.getenv(
        "DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c"
    )

    branch_db_url, branch_ro_url, is_neon, branch_id = asyncio.run(
        _setup_preview_branch(base_db_url)
    )
    print(f"[e2e-preview] Provisioned branch_plpgsql_candidate: {branch_id} (neon={is_neon})")

    env = os.environ.copy()
    env["DATABASE_URL"] = branch_db_url
    env["READONLY_DATABASE_URL"] = branch_ro_url
    env["NEXT_PUBLIC_API_URL"] = "http://localhost:8000"
    env["PLAYWRIGHT_BASE_URL"] = "http://localhost:3000"

    py_exe = str(REPO_ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
    pnpm_cmd = "pnpm.cmd" if os.name == "nt" else "pnpm"

    api_proc = subprocess.Popen(
        [py_exe, "-m", "uvicorn", "orchestrator_api.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=str(REPO_ROOT),
        env=env,
    )
    web_proc = subprocess.Popen(
        [pnpm_cmd, "--filter", "web-console", "start"],
        cwd=str(REPO_ROOT),
        env=env,
    )

    try:
        _wait_for_http("http://127.0.0.1:8000/health", timeout_s=45.0)
        _wait_for_http("http://127.0.0.1:3000/", timeout_s=45.0)
        print("[e2e-preview] FastAPI & Next.js preview healthy; running Playwright E2E...")
        pw = subprocess.run(
            [pnpm_cmd, "--filter", "e2e-playwright", "test"],
            cwd=str(REPO_ROOT),
            env=env,
        )
        return pw.returncode
    finally:
        for proc in (web_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
        asyncio.run(_teardown_preview_branch(base_db_url, is_neon, branch_id))
        print(f"[e2e-preview] Cleaned up preview servers and branch {branch_id}")


if __name__ == "__main__":
    sys.exit(main())
