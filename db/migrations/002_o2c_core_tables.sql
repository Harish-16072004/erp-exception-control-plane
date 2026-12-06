-- Phase 1: Core Order-to-Cash (O2C) ERP tables

CREATE TABLE IF NOT EXISTS o2c_po_lines (
  id BIGSERIAL PRIMARY KEY,
  po_number VARCHAR(32) NOT NULL,
  line_number INTEGER NOT NULL DEFAULT 1,
  sales_order_id VARCHAR(32) NOT NULL,
  outbound_delivery_id VARCHAR(32),
  vendor_id VARCHAR(32) NOT NULL,
  vendor_name VARCHAR(128) NOT NULL,
  sku VARCHAR(64) NOT NULL,
  ordered_qty NUMERIC(14, 4) NOT NULL CHECK (ordered_qty > 0),
  unit_price NUMERIC(14, 4) NOT NULL DEFAULT 100.0000,
  tolerance_pct NUMERIC(6, 2) NOT NULL DEFAULT 5.00,
  warehouse_code VARCHAR(16) NOT NULL DEFAULT 'MUM-01',
  currency VARCHAR(8) NOT NULL DEFAULT 'USD',
  erp_document_id VARCHAR(32) NOT NULL,
  -- Sensitive columns protected by Column-Level Security (CLS)
  vendor_bank_iban VARCHAR(64),
  unit_cost_margin NUMERIC(8, 4),
  employee_ssn VARCHAR(32),
  status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_o2c_po_lines_po_number ON o2c_po_lines (po_number);
CREATE INDEX IF NOT EXISTS idx_o2c_po_lines_vendor ON o2c_po_lines (vendor_id, warehouse_code);
CREATE INDEX IF NOT EXISTS idx_o2c_po_lines_so ON o2c_po_lines (sales_order_id);

CREATE TABLE IF NOT EXISTS o2c_grn_staging (
  id BIGSERIAL PRIMARY KEY,
  webhook_delivery_id VARCHAR(64) NOT NULL UNIQUE,
  asn_number VARCHAR(32),
  po_line_id BIGINT NOT NULL REFERENCES o2c_po_lines (id) ON DELETE CASCADE,
  qty NUMERIC(14, 4) NOT NULL,
  warehouse_code VARCHAR(16) NOT NULL DEFAULT 'MUM-01',
  grn_remarks TEXT NOT NULL DEFAULT '',
  raw_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  status VARCHAR(40) NOT NULL DEFAULT 'PENDING',
  error_code VARCHAR(64),
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  processed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_o2c_grn_staging_status ON o2c_grn_staging (status, po_line_id);
CREATE INDEX IF NOT EXISTS idx_o2c_grn_staging_po_line ON o2c_grn_staging (po_line_id, created_at, id);

CREATE TABLE IF NOT EXISTS o2c_grn_ledger (
  id BIGSERIAL PRIMARY KEY,
  staging_id BIGINT REFERENCES o2c_grn_staging (id) ON DELETE SET NULL,
  po_line_id BIGINT NOT NULL REFERENCES o2c_po_lines (id) ON DELETE CASCADE,
  qty NUMERIC(14, 4) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'POSTED',
  override_applied BOOLEAN NOT NULL DEFAULT FALSE,
  override_reason TEXT,
  batch_run_id VARCHAR(64) NOT NULL,
  posted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_o2c_grn_ledger_po_line ON o2c_grn_ledger (po_line_id);
CREATE INDEX IF NOT EXISTS idx_o2c_grn_ledger_batch ON o2c_grn_ledger (batch_run_id);
CREATE INDEX IF NOT EXISTS idx_o2c_grn_ledger_staging ON o2c_grn_ledger (staging_id);

CREATE TABLE IF NOT EXISTS o2c_gl_journal_entries (
  id BIGSERIAL PRIMARY KEY,
  grn_ledger_id BIGINT REFERENCES o2c_grn_ledger (id) ON DELETE CASCADE,
  po_line_id BIGINT NOT NULL REFERENCES o2c_po_lines (id) ON DELETE CASCADE,
  account_debit VARCHAR(32) NOT NULL DEFAULT '1400-INVENTORY',
  account_credit VARCHAR(32) NOT NULL DEFAULT '2100-GRIR',
  amount NUMERIC(16, 2) NOT NULL,
  currency VARCHAR(8) NOT NULL DEFAULT 'USD',
  batch_run_id VARCHAR(64) NOT NULL,
  posted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_o2c_gl_po_line ON o2c_gl_journal_entries (po_line_id);
CREATE INDEX IF NOT EXISTS idx_o2c_gl_batch ON o2c_gl_journal_entries (batch_run_id);

CREATE TABLE IF NOT EXISTS o2c_ap_invoices (
  id BIGSERIAL PRIMARY KEY,
  invoice_number VARCHAR(32) NOT NULL UNIQUE,
  po_line_id BIGINT NOT NULL REFERENCES o2c_po_lines (id) ON DELETE CASCADE,
  grn_ledger_id BIGINT REFERENCES o2c_grn_ledger (id) ON DELETE SET NULL,
  vendor_id VARCHAR(32) NOT NULL,
  total_amount NUMERIC(16, 2) NOT NULL,
  three_way_match_status VARCHAR(32) NOT NULL DEFAULT 'MATCHED',
  issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_o2c_ap_invoices_po ON o2c_ap_invoices (po_line_id);

CREATE TABLE IF NOT EXISTS o2c_audit_mutations (
  id BIGSERIAL PRIMARY KEY,
  table_name VARCHAR(64) NOT NULL,
  record_id BIGINT NOT NULL,
  po_line_id BIGINT,
  actor VARCHAR(64) NOT NULL,
  mutation_source VARCHAR(64) NOT NULL,
  old_state JSONB,
  new_state JSONB,
  reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_o2c_audit_mutations_source ON o2c_audit_mutations (mutation_source, po_line_id);
