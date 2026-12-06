"""Deterministic 50,000+ row O2C ledger seeder with anomaly & synthetic PII injection.

Usage:
    uv run python scripts/seed_o2c_ledger.py --rows 50000 --inject-anomalies
"""

from __future__ import annotations

import argparse
import io
import json
import os
import random
from datetime import datetime, timedelta, timezone

import psycopg
from dotenv import load_dotenv

from mcp_servers.incident_vector_mcp.embeddings import (
    compute_deterministic_embedding,
    format_pgvector_literal,
)
from security_boundary.pii_redactor import (
    generate_luhn_number,
    generate_non_luhn_number,
    generate_verhoeff_id,
)

HISTORICAL_INCIDENTS = [
    {
        "incident_id": "INC-2025-0412",
        "service_node": "GRN_Ingestion",
        "error_code": "TOLERANCE_EXCEEDED",
        "title": "Split ASN partial shipments trigger false tolerance breach in nightly GRN batch",
        "summary": (
            "Multiple 3PL ASN webhooks arrived for a single PO line. Legacy TypeScript N+1 job "
            "evaluated cumulative qty inconsistently across split deliveries, while vendor contact "
            "note contained Aadhaar 499118665246 and ERP reference 4920184756129380."
        ),
        "root_cause": (
            "Legacy reconcile_grns.ts executes per-row SELECT SUM(qty) queries inside a sequential "
            "for..of loop without window-function ordering on (po_line_id, created_at, id)."
        ),
        "resolution": (
            "Refactored cumulative receipt computation into a set-based PostgreSQL recursive/window CTE "
            "and verified zero row divergence on Neon twin branches."
        ),
    },
    {
        "incident_id": "INC-2025-0719",
        "service_node": "AP_ThreeWayMatch",
        "error_code": "UNDOCUMENTED_OVERRIDE",
        "title": "Undocumented BLR-02 warehouse 15% tolerance hotfix caused AP 3-way match drift",
        "summary": (
            "Warehouse BLR-02 shipments from VEND-BLR-09 bypassed the standard 5% tolerance cap "
            "via manual SQL hotfix and hardcoded TypeScript branch. Escalation ticket referenced "
            "corporate card 4532015112830366 during freight dispute."
        ),
        "root_cause": (
            "Manual SQL updates in o2c_audit_mutations (mutation_source='MANUAL_SQL_HOTFIX') diverged "
            "from expected Process Graph DAG transition rules."
        ),
        "resolution": (
            "Captured BLR-02 conditional override inside AST-extracted business rules and surfaced "
            "the override explicitly in synthesized PL/pgSQL."
        ),
    },
    {
        "incident_id": "INC-2025-0903",
        "service_node": "3PL_Webhook",
        "error_code": "PO_LINE_NOT_FOUND",
        "title": "3PL webhook dead-letter spike after out-of-order OutboundDelivery sync",
        "summary": (
            "GRN_RECEIVED webhook delivered before OutboundDelivery replication completed, "
            "causing foreign-key/lookup rejection in o2c_grn_staging."
        ),
        "root_cause": "Missing upstream OutboundDelivery sync check prior to webhook emission.",
        "resolution": "Queued dead-letter payloads and replayed via HMAC-signed operator approval.",
    },
    {
        "incident_id": "INC-2025-1122",
        "service_node": "GRN_Ingestion",
        "error_code": "BATCH_TIMEOUT_N_PLUS_1",
        "title": "Nightly TypeScript GRN reconciliation exceeded SLA after 50k-row backlog",
        "summary": (
            "Over 200,000 sequential PostgreSQL round-trips from Node.js pool.query loop exhausted "
            "connection pool and spiked Node heap above 1.4 GB."
        ),
        "root_cause": "O(N) database round-trips and O(N^2) nested .filter().find() vendor catalog lookups.",
        "resolution": "Replaced Node.js loop with set-based PL/pgSQL procedure reconcile_pending_grns_batch.",
    },
    {
        "incident_id": "INC-2026-0108",
        "service_node": "GL_Posting",
        "error_code": "ROUNDING_VARIANCE",
        "title": "Sub-cent GRIR accrual rounding mismatch between TS float math and SQL NUMERIC",
        "summary": (
            "IEEE-754 floating point multiplication in TypeScript created $0.01 GR/IR ledger variance "
            "during multi-line AP three-way match."
        ),
        "root_cause": "JS Number arithmetic without explicit scale rounding before GL insert.",
        "resolution": "Enforced ROUND(..., 2) on GL journal entries and ROUND(..., 4) on quantities.",
    },
]


def _copy_rows(conn: psycopg.Connection, table: str, columns: list[str], rows: list[tuple]) -> None:
    buf = io.StringIO()
    for row in rows:
        encoded = []
        for val in row:
            if val is None:
                encoded.append(r"\N")
            elif isinstance(val, bool):
                encoded.append("t" if val else "f")
            else:
                s = str(val)
                s = (
                    s.replace("\\", "\\\\")
                    .replace("\t", "\\t")
                    .replace("\n", "\\n")
                    .replace("\r", "\\r")
                )
                encoded.append(s)
        buf.write("\t".join(encoded) + "\n")
    buf.seek(0)
    cols_sql = ", ".join(columns)
    with conn.cursor() as cur:
        with cur.copy(f"COPY {table} ({cols_sql}) FROM STDIN") as copy:
            while chunk := buf.read(65536):
                copy.write(chunk)


def seed_database(database_url: str, total_rows: int = 50000, inject_anomalies: bool = True) -> dict[str, int]:
    """Seed O2C tables, historical incidents, and anomaly records deterministically."""
    rng = random.Random(42)
    base_time = datetime(2026, 11, 1, 8, 0, 0, tzinfo=timezone.utc)

    po_line_count = max(100, total_rows // 5)
    vendors = [
        ("VEND-MUM-01", "Apex Industrial Logistics", "MUM-01"),
        ("VEND-DEL-04", "NorthStar Components Pvt Ltd", "DEL-01"),
        ("VEND-BLR-09", "Deccan Precision 3PL", "BLR-02"),
        ("VEND-CHE-02", "Coromandel Freight Corp", "CHE-01"),
    ]
    skus = ["SKU-VALVE-900", "SKU-PUMP-440", "SKU-SENSOR-12", "SKU-GEAR-77", "SKU-MOTOR-305"]

    # Deterministic synthetic PII and non-Luhn 16-digit ERP IDs
    luhn_card_1 = generate_luhn_number("453201511283036")
    luhn_card_2 = generate_luhn_number("542523343010990")
    verhoeff_id_1 = generate_verhoeff_id("49911866524")
    verhoeff_id_2 = generate_verhoeff_id("78412904311")
    safe_erp_doc_1 = generate_non_luhn_number("492018475612938")
    safe_erp_doc_2 = generate_non_luhn_number("881029384756102")

    with psycopg.connect(database_url) as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    TRUNCATE TABLE
                      o2c_ap_invoices,
                      o2c_gl_journal_entries,
                      o2c_grn_ledger,
                      o2c_grn_staging,
                      o2c_audit_mutations,
                      o2c_po_lines,
                      incident_embeddings,
                      mcp_audit_log,
                      mcp_action_ledger
                    RESTART IDENTITY CASCADE
                    """
                )

            # 1. Seed PO Lines
            po_rows: list[tuple] = []
            po_meta: list[tuple[int, str, str, float, float, float]] = []
            for idx in range(1, po_line_count + 1):
                if idx <= 20 and inject_anomalies:
                    # Ensure early PO lines cover BLR-02 override & split ASN scenarios deterministically
                    vendor_id, vendor_name, warehouse = vendors[2] if idx % 2 == 0 else vendors[0]
                else:
                    vendor_id, vendor_name, warehouse = vendors[idx % len(vendors)]

                ordered_qty = float(rng.choice([100, 200, 250, 500, 1000]))
                unit_price = float(rng.choice([25.0, 48.5, 110.0, 240.0]))
                tolerance_pct = 5.0
                erp_doc_id = generate_non_luhn_number(f"4920{idx:011d}")
                created_at = (base_time + timedelta(minutes=idx)).isoformat()

                po_rows.append(
                    (
                        idx,
                        f"PO-2026-{idx:06d}",
                        1,
                        f"SO-2026-{idx:06d}",
                        f"OBD-2026-{idx:06d}",
                        vendor_id,
                        vendor_name,
                        skus[idx % len(skus)],
                        f"{ordered_qty:.4f}",
                        f"{unit_price:.4f}",
                        f"{tolerance_pct:.2f}",
                        warehouse,
                        "USD",
                        erp_doc_id,
                        f"DE8937040044053201{idx % 90 + 10:02d}00",
                        f"{rng.uniform(0.12, 0.38):.4f}",
                        f"999-{idx % 89 + 10:02d}-{idx % 8999 + 1000:04d}",
                        "OPEN",
                        created_at,
                    )
                )
                po_meta.append((idx, vendor_id, warehouse, ordered_qty, unit_price, tolerance_pct))

            _copy_rows(
                conn,
                "o2c_po_lines",
                [
                    "id",
                    "po_number",
                    "line_number",
                    "sales_order_id",
                    "outbound_delivery_id",
                    "vendor_id",
                    "vendor_name",
                    "sku",
                    "ordered_qty",
                    "unit_price",
                    "tolerance_pct",
                    "warehouse_code",
                    "currency",
                    "erp_document_id",
                    "vendor_bank_iban",
                    "unit_cost_margin",
                    "employee_ssn",
                    "status",
                    "created_at",
                ],
                po_rows,
            )

            # 2. Seed prior baseline GRN ledger rows (~15% of PO lines have prior partial receipts)
            prior_ledger_rows: list[tuple] = []
            prior_gl_rows: list[tuple] = []
            prior_ap_rows: list[tuple] = []
            prior_totals: dict[int, float] = {}
            ledger_id_seq = 1
            for po_id, vendor_id, _wh, ordered_qty, unit_price, _tol in po_meta:
                if po_id % 7 == 0:
                    prior_qty = round(ordered_qty * 0.4, 4)
                    prior_totals[po_id] = prior_qty
                    posted_at = (base_time + timedelta(hours=2, minutes=po_id % 300)).isoformat()
                    prior_ledger_rows.append(
                        (
                            ledger_id_seq,
                            None,
                            po_id,
                            f"{prior_qty:.4f}",
                            "POSTED",
                            False,
                            None,
                            "BATCH-INIT-SEED",
                            posted_at,
                        )
                    )
                    prior_gl_rows.append(
                        (
                            ledger_id_seq,
                            po_id,
                            "1400-INVENTORY",
                            "2100-GRIR",
                            f"{round(prior_qty * unit_price, 2):.2f}",
                            "USD",
                            "BATCH-INIT-SEED",
                            posted_at,
                        )
                    )
                    if po_id <= 200:
                        prior_ap_rows.append(
                            (
                                f"INV-2026-{ledger_id_seq:06d}",
                                po_id,
                                ledger_id_seq,
                                vendor_id,
                                f"{round(prior_qty * unit_price, 2):.2f}",
                                "MATCHED",
                                posted_at,
                            )
                        )
                    ledger_id_seq += 1

            if prior_ledger_rows:
                _copy_rows(
                    conn,
                    "o2c_grn_ledger",
                    [
                        "id",
                        "staging_id",
                        "po_line_id",
                        "qty",
                        "status",
                        "override_applied",
                        "override_reason",
                        "batch_run_id",
                        "posted_at",
                    ],
                    prior_ledger_rows,
                )
                _copy_rows(
                    conn,
                    "o2c_gl_journal_entries",
                    [
                        "grn_ledger_id",
                        "po_line_id",
                        "account_debit",
                        "account_credit",
                        "amount",
                        "currency",
                        "batch_run_id",
                        "posted_at",
                    ],
                    prior_gl_rows,
                )
                if prior_ap_rows:
                    _copy_rows(
                        conn,
                        "o2c_ap_invoices",
                        [
                            "invoice_number",
                            "po_line_id",
                            "grn_ledger_id",
                            "vendor_id",
                            "total_amount",
                            "three_way_match_status",
                            "issued_at",
                        ],
                        prior_ap_rows,
                    )

            # 3. Seed 50,000 GRN staging rows with realistic split ASNs, over-tolerance, overrides & PII
            staging_rows: list[tuple] = []
            audit_rows: list[tuple] = []

            for s_idx in range(1, total_rows + 1):
                po_idx = ((s_idx - 1) % po_line_count)
                po_id, vendor_id, warehouse, ordered_qty, _unit_price, _tol = po_meta[po_idx]
                wave = (s_idx - 1) // po_line_count  # 0..4 waves per PO line
                created_at = (base_time + timedelta(hours=4, seconds=s_idx)).isoformat()
                delivery_id = f"WH-3PL-{s_idx:07d}"
                asn_num = f"ASN-{100000 + s_idx}"

                # Default clean partial shipment
                qty = round(ordered_qty * 0.18, 2)
                remarks = f"Standard 3PL receipt for ERP document {safe_erp_doc_1}."
                status = "PENDING"
                error_code = None
                error_message = None

                if inject_anomalies:
                    if s_idx == 1:
                        # Iconic failed GRN anomaly for instant demo triage
                        qty = round(ordered_qty * 0.85, 2)
                        remarks = (
                            f"Split ASN partial receipt mismatch; driver KYC {verhoeff_id_1}, "
                            f"payment card {luhn_card_1}, ERP doc {safe_erp_doc_1}."
                        )
                        status = "EXCEPTION_OVER_TOLERANCE"
                        error_code = "TOLERANCE_EXCEEDED"
                        error_message = (
                            f"Cumulative receipt exceeds 5.0% tolerance on PO line {po_id} "
                            f"(split ASN backlog)."
                        )
                    elif s_idx == 2 and warehouse == "BLR-02":
                        # Undocumented BLR-02 warehouse override scenario (11.5% over ordered qty -> accepted under 15% override)
                        qty = round(ordered_qty * 1.11, 2)
                        remarks = (
                            f"BLR-02 dock variance override; reference doc {safe_erp_doc_2}."
                        )
                        audit_rows.append(
                            (
                                "o2c_grn_ledger",
                                s_idx,
                                po_id,
                                "ops_hotfix_dba",
                                "MANUAL_SQL_HOTFIX",
                                json.dumps({"tolerance_pct": 5.0}),
                                json.dumps({"tolerance_pct": 15.0, "warehouse_code": "BLR-02"}),
                                "Manual SQL tolerance override for VEND-BLR-09 at BLR-02 dock",
                                created_at,
                            )
                        )
                    elif s_idx % 25 == 0:
                        # Periodic tolerance breach candidate left PENDING for batch engine to flag
                        qty = round(ordered_qty * 0.55, 2)
                        remarks = f"Over-shipment wave {wave + 1}; ERP doc {safe_erp_doc_2}."
                    elif s_idx % 100 == 17:
                        # Synthetic PII in remarks alongside valid ERP document_id
                        remarks = (
                            f"Carrier note: card {luhn_card_2}, KYC {verhoeff_id_2}, "
                            f"ERP document {safe_erp_doc_1}."
                        )
                    elif warehouse == "BLR-02" and vendor_id == "VEND-BLR-09" and wave == 4:
                        qty = round(ordered_qty * 0.39, 2)
                        remarks = "BLR-02 cumulative shipment near 15% override ceiling."
                        if s_idx <= 500:
                            audit_rows.append(
                                (
                                    "o2c_po_lines",
                                    po_id,
                                    po_id,
                                    "legacy_hotfix_script",
                                    "MANUAL_SQL_HOTFIX",
                                    json.dumps({"effective_tolerance_pct": 5.0}),
                                    json.dumps({"effective_tolerance_pct": 15.0}),
                                    "Undocumented BLR-02 warehouse tolerance override",
                                    created_at,
                                )
                            )

                raw_payload = json.dumps(
                    {
                        "event_type": "GRN_RECEIVED",
                        "webhook_delivery_id": delivery_id,
                        "asn_number": asn_num,
                        "po_line_id": po_id,
                        "qty": qty,
                        "warehouse_code": warehouse,
                        "erp_document_id": safe_erp_doc_1 if s_idx % 2 == 0 else safe_erp_doc_2,
                        "remarks": remarks,
                    }
                )

                staging_rows.append(
                    (
                        s_idx,
                        delivery_id,
                        asn_num,
                        po_id,
                        f"{qty:.4f}",
                        warehouse,
                        remarks,
                        raw_payload,
                        status,
                        error_code,
                        error_message,
                        created_at,
                    )
                )

            _copy_rows(
                conn,
                "o2c_grn_staging",
                [
                    "id",
                    "webhook_delivery_id",
                    "asn_number",
                    "po_line_id",
                    "qty",
                    "warehouse_code",
                    "grn_remarks",
                    "raw_payload",
                    "status",
                    "error_code",
                    "error_message",
                    "created_at",
                ],
                staging_rows,
            )

            if audit_rows:
                _copy_rows(
                    conn,
                    "o2c_audit_mutations",
                    [
                        "table_name",
                        "record_id",
                        "po_line_id",
                        "actor",
                        "mutation_source",
                        "old_state",
                        "new_state",
                        "reason",
                        "created_at",
                    ],
                    audit_rows,
                )

            # 4. Seed historical incidents with 1536-d pgvector embeddings
            with conn.cursor() as cur:
                for inc in HISTORICAL_INCIDENTS:
                    doc_text = f"{inc['title']} {inc['summary']} {inc['root_cause']} {inc['error_code']}"
                    emb = compute_deterministic_embedding(doc_text)
                    cur.execute(
                        """
                        INSERT INTO incident_embeddings (
                          incident_id, service_node, error_code, title, summary, root_cause, resolution, raw_context, embedding
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::vector)
                        """,
                        (
                            inc["incident_id"],
                            inc["service_node"],
                            inc["error_code"],
                            inc["title"],
                            inc["summary"],
                            inc["root_cause"],
                            inc["resolution"],
                            json.dumps({"luhn_sample": luhn_card_1, "erp_document_id": safe_erp_doc_1}),
                            format_pgvector_literal(emb),
                        ),
                    )

                # Synchronize sequences after explicit ID COPY
                cur.execute("SELECT setval(pg_get_serial_sequence('o2c_po_lines', 'id'), COALESCE(MAX(id), 1)) FROM o2c_po_lines")
                cur.execute("SELECT setval(pg_get_serial_sequence('o2c_grn_staging', 'id'), COALESCE(MAX(id), 1)) FROM o2c_grn_staging")
                cur.execute("SELECT setval(pg_get_serial_sequence('o2c_grn_ledger', 'id'), COALESCE(MAX(id), 1)) FROM o2c_grn_ledger")

    return {
        "po_lines": po_line_count,
        "grn_staging": total_rows,
        "prior_grn_ledger": len(prior_ledger_rows),
        "audit_mutations": len(audit_rows),
        "historical_incidents": len(HISTORICAL_INCIDENTS),
    }


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Seed O2C PostgreSQL tables with realistic ERP volumes & anomalies.")
    parser.add_argument("--rows", type=int, default=50000, help="Number of GRN staging rows to seed.")
    parser.add_argument("--inject-anomalies", action="store_true", help="Inject split ASN, tolerance, BLR-02 override, and PII anomalies.")
    parser.add_argument(
        "--database-url",
        default=os.getenv("DATABASE_URL", "postgresql://erp_admin:erp_secret@localhost:5437/erp_o2c"),
    )
    args = parser.parse_args()

    stats = seed_database(args.database_url, total_rows=args.rows, inject_anomalies=args.inject_anomalies)
    print(f"Seeded O2C ledger successfully: {json.dumps(stats)}")


if __name__ == "__main__":
    main()
