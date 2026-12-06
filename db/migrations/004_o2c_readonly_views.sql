-- Phase 1: Restricted read-only o2c_* views for MCP agent query scoping
-- Sensitive CLS columns (vendor_bank_iban, unit_cost_margin, employee_ssn) are omitted at the DB view layer
-- as defense-in-depth behind the sqlglot AST CLS policy engine.

CREATE OR REPLACE VIEW o2c_po_lines_view AS
SELECT
  id,
  po_number,
  line_number,
  sales_order_id,
  outbound_delivery_id,
  vendor_id,
  vendor_name,
  sku,
  ordered_qty,
  unit_price,
  tolerance_pct,
  warehouse_code,
  currency,
  erp_document_id,
  status,
  created_at
FROM o2c_po_lines;

CREATE OR REPLACE VIEW o2c_grn_staging_view AS
SELECT
  id,
  webhook_delivery_id,
  asn_number,
  po_line_id,
  qty,
  warehouse_code,
  grn_remarks,
  raw_payload,
  status,
  error_code,
  error_message,
  created_at,
  processed_at
FROM o2c_grn_staging;

CREATE OR REPLACE VIEW o2c_grn_ledger_view AS
SELECT
  id,
  staging_id,
  po_line_id,
  qty,
  status,
  override_applied,
  override_reason,
  batch_run_id,
  posted_at
FROM o2c_grn_ledger;

CREATE OR REPLACE VIEW o2c_gl_journal_entries_view AS
SELECT
  id,
  grn_ledger_id,
  po_line_id,
  account_debit,
  account_credit,
  amount,
  currency,
  batch_run_id,
  posted_at
FROM o2c_gl_journal_entries;

CREATE OR REPLACE VIEW o2c_ap_invoices_view AS
SELECT
  id,
  invoice_number,
  po_line_id,
  grn_ledger_id,
  vendor_id,
  total_amount,
  three_way_match_status,
  issued_at
FROM o2c_ap_invoices;

CREATE OR REPLACE VIEW o2c_audit_mutations_view AS
SELECT
  id,
  table_name,
  record_id,
  po_line_id,
  actor,
  mutation_source,
  old_state,
  new_state,
  reason,
  created_at
FROM o2c_audit_mutations;

-- Enforce least privilege on mcp_readonly
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM mcp_readonly;
GRANT USAGE ON SCHEMA public TO mcp_readonly;
GRANT SELECT ON
  o2c_po_lines_view,
  o2c_grn_staging_view,
  o2c_grn_ledger_view,
  o2c_gl_journal_entries_view,
  o2c_ap_invoices_view,
  o2c_audit_mutations_view
TO mcp_readonly;
