"""HMAC-SHA256 human-in-the-loop token signing and PostgreSQL advisory-locked idempotency gate."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import psycopg
from psycopg.types.json import Jsonb


class HMACSecurityError(Exception):
    """Base error for HMAC approval validation and idempotency enforcement."""


class InvalidSignatureError(HMACSecurityError):
    """Raised when an approval token HMAC signature fails verification."""


class TokenExpiredError(HMACSecurityError):
    """Raised when an approval token has passed its expires_at deadline."""


class IdempotencyConflictError(HMACSecurityError):
    """Raised when an idempotency key is reused with mismatched action metadata."""


@dataclass(slots=True)
class ActionPayload:
    action_type: str
    target_ast_hash: str
    db_branch_id: str
    expires_at: str
    idempotency_key: str

    def canonical_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))


@dataclass(slots=True)
class SignedActionToken:
    payload: ActionPayload
    hmac_signature: str


def compute_ast_sha256(source: str) -> str:
    """Compute canonical SHA-256 hex digest of SQL/AST source."""
    normalized = "\n".join(line.rstrip() for line in source.strip().splitlines())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _advisory_lock_key(idempotency_key: str) -> int:
    digest = hashlib.sha256(idempotency_key.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=False) & 0x7FFFFFFFFFFFFFFF


class HMACGate:
    """Signs, verifies, and executes human-approved mutating actions with idempotency guarantees."""

    def __init__(self, secret: str | None = None) -> None:
        resolved = secret or os.getenv("MCP_HMAC_SECRET", "")
        if not resolved:
            raise ValueError("MCP_HMAC_SECRET must be configured for HMACGate.")
        self._secret = resolved.encode("utf-8")

    def create_signed_token(
        self,
        *,
        action_type: str,
        target_ast_hash: str,
        db_branch_id: str,
        ttl_seconds: int = 900,
        idempotency_key: str | None = None,
        expires_at: datetime | None = None,
    ) -> SignedActionToken:
        expiry = expires_at or (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds))
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        payload = ActionPayload(
            action_type=action_type,
            target_ast_hash=target_ast_hash,
            db_branch_id=db_branch_id,
            expires_at=expiry.isoformat(),
            idempotency_key=idempotency_key or str(uuid.uuid4()),
        )
        sig = self.sign(payload)
        return SignedActionToken(payload=payload, hmac_signature=sig)

    def sign(self, payload: ActionPayload) -> str:
        return hmac.new(
            self._secret,
            payload.canonical_json().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def verify(
        self,
        payload: ActionPayload,
        provided_signature: str,
        *,
        now: datetime | None = None,
    ) -> None:
        expected = self.sign(payload)
        if not hmac.compare_digest(expected, provided_signature):
            raise InvalidSignatureError("HMAC-SHA256 approval signature verification failed.")

        try:
            expiry_dt = datetime.fromisoformat(payload.expires_at)
        except ValueError as exc:
            raise TokenExpiredError(f"Invalid expires_at timestamp: {payload.expires_at}") from exc

        if expiry_dt.tzinfo is None:
            expiry_dt = expiry_dt.replace(tzinfo=timezone.utc)

        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)

        if current > expiry_dt:
            raise TokenExpiredError(
                f"Approval token expired at {expiry_dt.isoformat()} (current={current.isoformat()})."
            )

    def execute_idempotent(
        self,
        database_url: str,
        payload: ActionPayload,
        hmac_signature: str,
        approved_by: str,
        executor: Callable[[psycopg.Connection[Any]], dict[str, Any]],
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Verify HMAC token and execute callback once under a PostgreSQL advisory lock."""
        self.verify(payload, hmac_signature, now=now)
        lock_key = _advisory_lock_key(payload.idempotency_key)

        with psycopg.connect(database_url) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_xact_lock(%s)", (lock_key,))
                    cur.execute(
                        """
                        SELECT action_type, target_ast_hash, db_branch_id, execution_receipt, approved_by, executed_at
                        FROM mcp_action_ledger
                        WHERE idempotency_key = %s
                        """,
                        (payload.idempotency_key,),
                    )
                    existing = cur.fetchone()
                    if existing is not None:
                        stored_action, stored_hash, stored_branch, stored_receipt, stored_approver, executed_at = existing
                        if (
                            stored_action != payload.action_type
                            or stored_hash != payload.target_ast_hash
                            or stored_branch != payload.db_branch_id
                        ):
                            raise IdempotencyConflictError(
                                "Idempotency key already bound to a different action payload."
                            )
                        receipt = dict(stored_receipt or {})
                        receipt["idempotent_replay"] = True
                        receipt["approved_by"] = stored_approver
                        receipt["executed_at"] = executed_at.isoformat() if hasattr(executed_at, "isoformat") else str(executed_at)
                        return receipt

                    receipt = executor(conn)
                    cur.execute(
                        """
                        INSERT INTO mcp_action_ledger (
                          idempotency_key,
                          action_type,
                          target_ast_hash,
                          db_branch_id,
                          expires_at,
                          hmac_signature,
                          approved_by,
                          ast_sha256,
                          execution_receipt
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        RETURNING executed_at
                        """,
                        (
                            payload.idempotency_key,
                            payload.action_type,
                            payload.target_ast_hash,
                            payload.db_branch_id,
                            payload.expires_at,
                            hmac_signature,
                            approved_by,
                            payload.target_ast_hash,
                            Jsonb(receipt),
                        ),
                    )
                    inserted_at = cur.fetchone()[0]
                    result = dict(receipt)
                    result["idempotent_replay"] = False
                    result["approved_by"] = approved_by
                    result["executed_at"] = inserted_at.isoformat()
                    return result
