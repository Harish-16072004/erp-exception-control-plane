import { expect, test } from "@playwright/test";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

test.describe("ERP Exception Intelligence & Modernization Control Plane E2E", () => {
  test("end-to-end GRN ingestion, DAG triage, AST refactor equivalence proof, HMAC sign-off, and audit/ledger checks", async ({
    page,
    request,
  }) => {
    // 1. Navigate to Next.js Control Plane Console
    await page.goto("/");
    await expect(
      page.getByRole("heading", { name: /ERP Exception Intelligence/i })
    ).toBeVisible();

    // Verify O2C DAG nodes are rendered
    for (const nodeId of [
      "SalesOrder",
      "OutboundDelivery",
      "3PL_Webhook",
      "GRN_Ingestion",
      "AP_ThreeWayMatch",
      "GL_Posting",
    ]) {
      await expect(page.getByTestId(`dag-node-${nodeId}`)).toBeVisible();
    }

    // 2. Simulate failed 3PL GRN webhook and observe SSE diagnostic triage
    await page.getByTestId("simulate-webhook-btn").click();
    await expect(page.getByTestId("triage-sse-log")).toContainText("triage_complete", {
      timeout: 20_000,
    });
    const triagePanel = page.getByTestId("incident-triage-panel");
    await expect(triagePanel).toContainText("[REDACTED_VERHOEFF_ID]");
    await expect(triagePanel).toContainText("4920184756129380");
    await expect(triagePanel).toContainText("BLR-02");

    // 3. Switch to Diff & Equivalence Viewer and run AST refactor + twin-branch EXCEPT ALL proof
    await page.getByTestId("tab-diff").click();
    await page.getByTestId("run-refactor-verify-btn").click();
    await expect(page.getByTestId("neon-proof-table")).toBeVisible({ timeout: 45_000 });
    await expect(page.getByTestId("neon-proof-table")).toContainText("EXCEPT ALL = 0 PROVEN");
    await expect(page.getByTestId("synthesized-plpgsql-code")).toContainText(
      "reconcile_pending_grns_batch"
    );

    // 4. Proceed to HMAC Approval Gate and sign + execute deployment
    await page.getByTestId("proceed-approval-btn").click();
    await expect(page.getByTestId("hmac-approval-panel")).toBeVisible();
    await page.getByTestId("execute-hmac-approval-btn").click();
    await expect(page.getByTestId("execution-receipt-banner")).toContainText(
      "idempotent_replay: false",
      { timeout: 30_000 }
    );

    // Verify clicking again demonstrates idempotent replay protection
    await page.getByTestId("execute-hmac-approval-btn").click();
    await expect(page.getByTestId("execution-receipt-banner")).toContainText(
      "idempotent_replay: true",
      { timeout: 15_000 }
    );

    // 5. Verify Zero-Trust SQL Sandbox, Live Audit Log, GRN Ledger & AP Three-Way Match Invoice
    await page.getByTestId("tab-audit").click();
    await expect(page.getByTestId("audit-ledger-panel")).toBeVisible();

    // Execute CLS-protected SQL query
    await page.getByTestId("mcp-sql-run-btn").click();
    await expect(page.getByTestId("mcp-sql-output")).toContainText("***REDACTED_BY_CLS***");

    // Attempt DDL DROP TABLE and verify Zero-Trust gate blocks it
    await page.getByRole("button", { name: "Test DDL Block" }).click();
    await expect(page.getByTestId("mcp-sql-error")).toContainText("Zero-Trust AST Gate Blocked");

    // Verify audit log table and downstream ledger/invoice views
    await expect(page.getByTestId("audit-log-table")).toContainText("BLOCKED_AST");
    await expect(page.getByTestId("grn-ledger-table")).toContainText("PO-2026-");
    await expect(page.getByTestId("ap-invoices-table")).toContainText("INV-2026-");

    // Verify AP invoice document endpoint directly
    const invResp = await request.get(`${API_URL}/api/o2c/invoices/1/document`);
    expect(invResp.status()).toBe(200);
    expect(await invResp.text()).toContain("ERP Three-Way Match Invoice");
  });
});
