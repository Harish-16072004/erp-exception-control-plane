"""Tests for HMAC-SHA256 signing, expiry, tampering, and concurrent idempotent replay."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from security_boundary.hmac_gate import (
    ActionPayload,
    HMACGate,
    IdempotencyConflictError,
    InvalidSignatureError,
    TokenExpiredError,
)


def _db_available(url: str) -> bool:
    try:
        with psycopg.connect(url, connect_timeout=1) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM mcp_action_ledger LIMIT 1")
        return True
    except Exception:
        return False


def test_hmac_sign_and_verify_succeeds() -> None:
    gate = HMACGate(secret="unit-test-secret-key")
    token = gate.create_signed_token(
        action_type="DEPLOY_PLPGSQL",
        target_ast_hash="abc123def456",
        db_branch_id="branch_plpgsql_candidate",
        ttl_seconds=300,
    )
    gate.verify(token.payload, token.hmac_signature)


def test_hmac_rejects_tampered_payload_and_bad_signature() -> None:
    gate = HMACGate(secret="unit-test-secret-key")
    token = gate.create_signed_token(
        action_type="DEPLOY_PLPGSQL",
        target_ast_hash="abc123def456",
        db_branch_id="branch_plpgsql_candidate",
    )

    with pytest.raises(InvalidSignatureError):
        gate.verify(token.payload, "0" * 64)

    tampered = ActionPayload(
        action_type=token.payload.action_type,
        target_ast_hash="tampered_hash_999",
        db_branch_id=token.payload.db_branch_id,
        expires_at=token.payload.expires_at,
        idempotency_key=token.payload.idempotency_key,
    )
    with pytest.raises(InvalidSignatureError):
        gate.verify(tampered, token.hmac_signature)


def test_hmac_rejects_expired_token() -> None:
    gate = HMACGate(secret="unit-test-secret-key")
    past = datetime.now(timezone.utc) - timedelta(seconds=10)
    token = gate.create_signed_token(
        action_type="REPLAY_WEBHOOK",
        target_ast_hash="hash123",
        db_branch_id="main",
        expires_at=past,
    )
    with pytest.raises(TokenExpiredError):
        gate.verify(token.payload, token.hmac_signature)


def test_hmac_concurrent_idempotent_replay_executes_strictly_once() -> None:
    db_url = os.getenv("DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c")
    if not _db_available(db_url):
        pytest.skip("PostgreSQL with migrated mcp_action_ledger not reachable in current environment.")

    gate = HMACGate(secret="unit-test-secret-key")
    token = gate.create_signed_token(
        action_type="DEPLOY_PLPGSQL",
        target_ast_hash="sha256-concurrent-test",
        db_branch_id="branch_plpgsql_candidate",
    )
    executions = 0

    def _run_once(_conn: psycopg.Connection) -> dict:
        nonlocal executions
        executions += 1
        return {"status": "DEPLOYED", "execution_seq": executions}

    def _worker() -> dict:
        return gate.execute_idempotent(
            db_url,
            token.payload,
            token.hmac_signature,
            "sec-test-approver",
            _run_once,
        )

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda _: _worker(), range(5)))

    assert executions == 1
    fresh_count = sum(1 for r in results if not r["idempotent_replay"])
    replay_count = sum(1 for r in results if r["idempotent_replay"])
    assert fresh_count == 1
    assert replay_count == 4

    # Reusing the same idempotency_key for a different AST hash must raise IdempotencyConflictError
    conflicting = gate.create_signed_token(
        action_type="DEPLOY_PLPGSQL",
        target_ast_hash="different-ast-hash",
        db_branch_id="branch_plpgsql_candidate",
        idempotency_key=token.payload.idempotency_key,
    )
    with pytest.raises(IdempotencyConflictError):
        gate.execute_idempotent(
            db_url,
            conflicting.payload,
            conflicting.hmac_signature,
            "sec-test-approver",
            _run_once,
        )
