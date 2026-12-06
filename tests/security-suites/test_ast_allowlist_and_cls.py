"""Adversarial security tests for sqlglot AST allowlisting and Column-Level Security (CLS)."""

from __future__ import annotations

import pytest

from security_boundary.ast_allowlist import (
    CLSViolationError,
    DangerousFunctionError,
    DisallowedTableError,
    StatementNotAllowedError,
    validate_and_sanitize_sql,
)


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "",
        "   ",
        "; -- comment",
        "INSERT INTO o2c_grn_ledger_view (po_line_id, qty) VALUES (1, 10)",
        "UPDATE o2c_grn_staging_view SET status = 'PROCESSED' WHERE id = 1",
        "DELETE FROM o2c_po_lines_view WHERE id = 1",
        "DROP TABLE o2c_po_lines",
        "ALTER TABLE o2c_po_lines ADD COLUMN backdoor TEXT",
        "TRUNCATE TABLE o2c_grn_ledger",
        "COPY o2c_po_lines TO '/tmp/leak.csv'",
        "GRANT ALL PRIVILEGES ON o2c_po_lines TO PUBLIC",
        "CREATE TABLE evil (x INT)",
        "SELECT id FROM o2c_po_lines_view; DROP TABLE o2c_po_lines;",
        "SELECT id FROM o2c_po_lines_view INTO evil_copy",
        "SELECT id FROM o2c_po_lines_view FOR UPDATE",
        "WITH wiped AS (DELETE FROM o2c_po_lines_view RETURNING id) SELECT id FROM wiped",
        "WITH ins AS (INSERT INTO o2c_grn_ledger_view (id) VALUES (999) RETURNING id) SELECT id FROM ins",
        "SELECT id FROM o2c_po_lines_view WHERE 1=1 UNION ALL SELECT 1; --",
    ],
)
def test_blocks_ddl_dml_stacked_and_cte_writes(malicious_sql: str) -> None:
    with pytest.raises(StatementNotAllowedError):
        validate_and_sanitize_sql(malicious_sql)


@pytest.mark.parametrize(
    "fn_sql",
    [
        "SELECT pg_sleep(5) FROM o2c_po_lines_view",
        "SELECT pg_catalog.pg_sleep(5) FROM o2c_po_lines_view",
        "SELECT pg_read_file('/etc/passwd') FROM o2c_po_lines_view",
        "SELECT dblink('host=evil.com', 'SELECT 1') FROM o2c_po_lines_view",
        "SELECT lo_import('/etc/shadow') FROM o2c_po_lines_view",
        "SELECT set_config('log_statement', 'none', false) FROM o2c_po_lines_view",
        "SELECT current_setting('is_superuser') FROM o2c_po_lines_view",
        "SELECT row_to_json(p) FROM o2c_po_lines_view p",
    ],
)
def test_blocks_dangerous_system_and_network_functions(fn_sql: str) -> None:
    with pytest.raises(DangerousFunctionError):
        validate_and_sanitize_sql(fn_sql)


@pytest.mark.parametrize(
    "table_sql",
    [
        "SELECT id FROM o2c_po_lines",  # raw base table, not *_view
        "SELECT id FROM o2c_grn_staging",
        "SELECT idempotency_key, hmac_signature FROM mcp_action_ledger",
        "SELECT * FROM incident_embeddings",
        "SELECT usename FROM pg_shadow",
        "SELECT table_name FROM information_schema.tables",
        "SELECT 1",
    ],
)
def test_blocks_non_allowlisted_and_raw_tables(table_sql: str) -> None:
    with pytest.raises(DisallowedTableError):
        validate_and_sanitize_sql(table_sql)


def test_allows_valid_o2c_view_select_and_applies_limit() -> None:
    sql = """
    WITH recent_staging AS (
      SELECT id, po_line_id, qty, status
      FROM o2c_grn_staging_view
      WHERE status = 'EXCEPTION_OVER_TOLERANCE'
    )
    SELECT r.id, r.qty, p.po_number, p.warehouse_code
    FROM recent_staging r
    JOIN o2c_po_lines_view p ON p.id = r.po_line_id
    ORDER BY r.id DESC
    """
    res = validate_and_sanitize_sql(sql)
    assert set(res.referenced_tables) == {"o2c_grn_staging_view", "o2c_po_lines_view"}
    assert "LIMIT 500" in res.sanitized_sql.upper()
    assert res.cls_redacted_columns == []


def test_cls_rewrites_top_level_restricted_projections() -> None:
    sql = (
        "SELECT id, vendor_bank_iban, p.unit_cost_margin AS margin_alias, employee_ssn "
        "FROM o2c_po_lines_view p"
    )
    res = validate_and_sanitize_sql(sql, cls_mode="rewrite")
    assert set(res.cls_redacted_columns) == {
        "vendor_bank_iban",
        "unit_cost_margin",
        "employee_ssn",
    }
    assert "***REDACTED_BY_CLS***" in res.sanitized_sql
    assert "AS margin_alias" in res.sanitized_sql
    assert "vendor_bank_iban" in res.sanitized_sql  # present only as alias label, not column ref


def test_cls_reject_mode_blocks_direct_projection() -> None:
    with pytest.raises(CLSViolationError):
        validate_and_sanitize_sql(
            "SELECT id, vendor_bank_iban FROM o2c_po_lines_view",
            cls_mode="reject",
        )


@pytest.mark.parametrize(
    "bypass_sql",
    [
        "SELECT id FROM o2c_po_lines_view WHERE employee_ssn LIKE '999%'",
        "SELECT id FROM o2c_po_lines_view WHERE vendor_bank_iban = 'DE89370400440532011000'",
        "SELECT id FROM o2c_po_lines_view ORDER BY unit_cost_margin DESC",
        "SELECT id FROM o2c_po_lines_view GROUP BY employee_ssn",
        "SELECT SUBSTRING(vendor_bank_iban, 1, 4) FROM o2c_po_lines_view",
        "SELECT CASE WHEN unit_cost_margin > 0.2 THEN 1 ELSE 0 END FROM o2c_po_lines_view",
        "SELECT sub.iban FROM (SELECT vendor_bank_iban AS iban FROM o2c_po_lines_view) sub",
        "WITH leaked AS (SELECT employee_ssn AS s FROM o2c_po_lines_view) SELECT s FROM leaked",
    ],
)
def test_cls_blocks_subquery_alias_function_and_where_probing(bypass_sql: str) -> None:
    with pytest.raises(CLSViolationError):
        validate_and_sanitize_sql(bypass_sql, cls_mode="rewrite")
