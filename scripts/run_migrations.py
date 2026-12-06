"""Idempotent PostgreSQL migration runner for local Docker and Neon branches."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv

DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "db" / "migrations"


def run_migrations(database_url: str, migrations_dir: Path = DEFAULT_MIGRATIONS_DIR) -> list[str]:
    """Execute SQL migration files in lexical order against the target PostgreSQL database."""
    sql_files = sorted(migrations_dir.glob("*.sql"))
    applied: list[str] = []
    with psycopg.connect(database_url, autocommit=True) as conn:
        with conn.cursor() as cur:
            for sql_file in sql_files:
                sql = sql_file.read_text(encoding="utf-8")
                cur.execute(sql)
                applied.append(sql_file.name)
    return applied


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Apply ERP control-plane SQL migrations.")
    parser.add_argument(
        "--database-url",
        default=os.getenv("DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c"),
    )
    args = parser.parse_args()
    applied = run_migrations(args.database_url)
    print(f"Applied {len(applied)} migration files: {', '.join(applied)}")


if __name__ == "__main__":
    main()
