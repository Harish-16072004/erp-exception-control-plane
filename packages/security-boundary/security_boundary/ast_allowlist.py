"""sqlglot-based AST query allowlisting and Column-Level Security (CLS) enforcement."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

ALLOWLISTED_VIEWS: frozenset[str] = frozenset(
    {
        "o2c_po_lines_view",
        "o2c_grn_staging_view",
        "o2c_grn_ledger_view",
        "o2c_gl_journal_entries_view",
        "o2c_ap_invoices_view",
        "o2c_audit_mutations_view",
    }
)

RESTRICTED_CLS_COLUMNS: frozenset[str] = frozenset(
    {
        "vendor_bank_iban",
        "unit_cost_margin",
        "employee_ssn",
    }
)

DANGEROUS_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_sleep",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "pg_write_file",
        "pg_execute_server_program",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_advisory_lock",
        "pg_advisory_xact_lock",
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "dblink_send_query",
        "lo_import",
        "lo_export",
        "lo_get",
        "lo_put",
        "lo_unlink",
        "set_config",
        "current_setting",
        "query_to_xml",
        "table_to_xml",
        "cursor_to_xml",
        "inet_server_addr",
        "inet_client_addr",
        "row_to_json",
        "to_json",
        "to_jsonb",
    }
)

DANGEROUS_FUNCTION_PREFIXES: tuple[str, ...] = ("pg_", "dblink", "lo_")

FORBIDDEN_NODE_TYPES: tuple[type[exp.Expression], ...] = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.Command,
    exp.Grant,
    exp.Revoke,
    exp.Merge,
    exp.Commit,
    exp.Rollback,
    exp.Set,
    exp.Into,
    exp.Lock,
    exp.LockingStatement,
    exp.TruncateTable,
    exp.Analyze,
    exp.Copy,
)

CLS_REDACTED_LITERAL = "***REDACTED_BY_CLS***"


class ASTSecurityError(ValueError):
    """Base error raised when SQL fails zero-trust AST inspection."""


class StatementNotAllowedError(ASTSecurityError):
    """Raised when SQL is empty, stacked, non-SELECT, or contains write/DDL nodes."""


class DangerousFunctionError(ASTSecurityError):
    """Raised when SQL invokes a denylisted system/network/file function."""


class DisallowedTableError(ASTSecurityError):
    """Raised when SQL references any table/view outside allowlisted o2c_* views."""


class CLSViolationError(ASTSecurityError):
    """Raised when SQL accesses or probes a CLS-protected column."""


@dataclass(slots=True)
class ASTValidationResult:
    raw_sql: str
    sanitized_sql: str
    referenced_tables: list[str] = field(default_factory=list)
    cls_redacted_columns: list[str] = field(default_factory=list)
    cls_blocked: bool = False


def _normalize_ident(name: str | None) -> str:
    if not name:
        return ""
    return name.strip().strip('"').lower()


def _extract_function_name(node: exp.Expression) -> str:
    if isinstance(node, exp.Anonymous):
        return _normalize_ident(node.name)
    if isinstance(node, exp.Func):
        sql_name = node.sql_name() if callable(getattr(node, "sql_name", None)) else ""
        return _normalize_ident(sql_name or node.key)
    return ""


def _collect_cte_names(tree: exp.Expression) -> set[str]:
    cte_names: set[str] = set()
    for cte in tree.find_all(exp.CTE):
        alias = _normalize_ident(cte.alias_or_name)
        if alias:
            cte_names.add(alias)
    return cte_names


def _is_top_level_bare_projection(col: exp.Column, root_select: exp.Select) -> bool:
    """Return True only when col is a direct bare column projection (optionally aliased) on root SELECT."""
    parent = col.parent
    if isinstance(parent, exp.Alias):
        return parent.parent is root_select and parent in root_select.expressions
    return parent is root_select and col in root_select.expressions


def validate_and_sanitize_sql(
    sql: str,
    *,
    allowlisted_views: frozenset[str] = ALLOWLISTED_VIEWS,
    restricted_columns: frozenset[str] = RESTRICTED_CLS_COLUMNS,
    cls_mode: Literal["rewrite", "reject"] = "rewrite",
    default_limit: int | None = 500,
) -> ASTValidationResult:
    """Parse SQL with sqlglot, enforce read-only o2c_* views, block dangerous functions, and enforce CLS."""
    if not sql or not sql.strip():
        raise StatementNotAllowedError("SQL query must not be empty.")

    try:
        parsed = sqlglot.parse(sql, read="postgres")
    except ParseError as exc:
        raise StatementNotAllowedError(f"Invalid PostgreSQL SQL syntax: {exc}") from exc

    statements = [stmt for stmt in parsed if stmt is not None]
    if len(statements) == 0:
        raise StatementNotAllowedError("SQL query contains no executable statements.")
    if len(statements) > 1:
        raise StatementNotAllowedError("Stacked multi-statement SQL queries are forbidden.")

    tree = statements[0]
    if not isinstance(tree, exp.Select):
        raise StatementNotAllowedError(
            f"Only SELECT statements are permitted; received {type(tree).__name__}."
        )

    if tree.args.get("into") is not None:
        raise StatementNotAllowedError("SELECT ... INTO statements are forbidden.")

    # Check every node in the AST for forbidden write/DDL/command structures and dangerous functions.
    for node in tree.walk():
        if isinstance(node, FORBIDDEN_NODE_TYPES):
            raise StatementNotAllowedError(
                f"Forbidden SQL AST operation detected: {type(node).__name__}."
            )

        if isinstance(node, (exp.Func, exp.Anonymous)):
            fn_name = _extract_function_name(node)
            # Strip schema qualifier if present (e.g. pg_catalog.pg_sleep -> pg_sleep)
            bare_fn = fn_name.split(".")[-1]
            if bare_fn in DANGEROUS_FUNCTIONS or bare_fn.startswith(DANGEROUS_FUNCTION_PREFIXES):
                raise DangerousFunctionError(
                    f"Invocation of dangerous/system function '{bare_fn}' is forbidden."
                )

        # Also catch qualified function calls wrapped in Dot/Anonymous such as pg_catalog.pg_sleep(1)
        if isinstance(node, exp.Dot):
            dot_sql = _normalize_ident(node.sql(dialect="postgres"))
            tail_fn = dot_sql.split("(")[0].split(".")[-1]
            if tail_fn in DANGEROUS_FUNCTIONS or tail_fn.startswith(DANGEROUS_FUNCTION_PREFIXES):
                raise DangerousFunctionError(
                    f"Invocation of dangerous/system function '{tail_fn}' is forbidden."
                )

    # Validate table/view scoping across all exp.Table nodes (including inside CTEs & subqueries).
    cte_names = _collect_cte_names(tree)
    referenced_tables: list[str] = []
    for table in tree.find_all(exp.Table):
        schema_name = _normalize_ident(table.db)
        catalog_name = _normalize_ident(table.catalog)
        table_name = _normalize_ident(table.name)

        if catalog_name:
            raise DisallowedTableError(
                f"Cross-database reference '{catalog_name}.{table_name}' is forbidden."
            )
        if schema_name and schema_name != "public":
            raise DisallowedTableError(
                f"Schema '{schema_name}' is forbidden; only public allowlisted o2c_* views are permitted."
            )
        if table_name in cte_names and not schema_name:
            continue
        if not table_name.startswith("o2c_") or table_name not in allowlisted_views:
            raise DisallowedTableError(
                f"Table or view '{table_name}' is not in the allowlisted o2c_* read-views."
            )
        if table_name not in referenced_tables:
            referenced_tables.append(table_name)

    if not referenced_tables:
        raise DisallowedTableError(
            "Query must reference at least one allowlisted o2c_* read-view."
        )

    # Enforce Column-Level Security (CLS) across all exp.Column nodes.
    cls_redacted_columns: list[str] = []
    columns_to_rewrite: list[tuple[exp.Column, str]] = []

    for col in list(tree.find_all(exp.Column)):
        col_name = _normalize_ident(col.name)
        if col_name not in restricted_columns:
            continue

        if cls_mode == "reject":
            raise CLSViolationError(
                f"Access to CLS-protected column '{col_name}' is denied."
            )

        if not _is_top_level_bare_projection(col, tree):
            raise CLSViolationError(
                f"Probing or referencing CLS-protected column '{col_name}' inside predicates, "
                "functions, subqueries, CTEs, or ordering clauses is forbidden."
            )

        columns_to_rewrite.append((col, col_name))

    for col, col_name in columns_to_rewrite:
        parent = col.parent
        redacted_literal = exp.Literal.string(CLS_REDACTED_LITERAL)
        if isinstance(parent, exp.Alias):
            parent.set("this", redacted_literal)
        else:
            replacement = exp.alias_(redacted_literal, col.name or col_name, copy=False)
            col.replace(replacement)
        if col_name not in cls_redacted_columns:
            cls_redacted_columns.append(col_name)

    # Apply safety LIMIT if caller did not specify one.
    if default_limit is not None and tree.args.get("limit") is None:
        tree = tree.limit(default_limit)

    sanitized_sql = tree.sql(dialect="postgres")
    return ASTValidationResult(
        raw_sql=sql,
        sanitized_sql=sanitized_sql,
        referenced_tables=referenced_tables,
        cls_redacted_columns=cls_redacted_columns,
        cls_blocked=False,
    )
