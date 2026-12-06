"""Mock 3PL Fulfillment Webhook Emitter Service."""

from __future__ import annotations

import os
import random
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Mock 3PL Fulfillment Webhook Emitter", version="0.1.0")

ORCHESTRATOR_API_URL = os.getenv("ORCHESTRATOR_API_URL", "http://localhost:8000")
EMITTER_LOG: list[dict[str, Any]] = []


class EmitWebhookRequest(BaseModel):
    scenario: str = Field(
        default="tolerance_breach",
        description="One of: normal, split_asn, tolerance_breach, blr02_override, pii_leak",
    )
    po_line_id: int = 1
    qty: float | None = None
    warehouse_code: str | None = None
    target_url: str | None = None


def build_payload(req: EmitWebhookRequest) -> dict[str, Any]:
    delivery_id = f"WH-3PL-{uuid.uuid4().hex[:10].upper()}"
    asn = f"ASN-{random.randint(100000, 999999)}"
    scenario = req.scenario

    qty = req.qty
    warehouse = req.warehouse_code or "MUM-01"
    remarks = f"3PL dock receipt verified for ASN {asn}."

    if scenario == "normal":
        qty = qty if qty is not None else 50.0
    elif scenario == "split_asn":
        qty = qty if qty is not None else 45.0
        remarks = f"Partial shipment 2 of 2 under split {asn}; cumulative check required."
    elif scenario == "tolerance_breach":
        qty = qty if qty is not None else 185.0
        remarks = f"Over-shipment delivered at dock; ERP document 4920184756129380 mismatch."
    elif scenario == "blr02_override":
        qty = qty if qty is not None else 112.0
        warehouse = req.warehouse_code or "BLR-02"
        remarks = "BLR-02 expedited vendor receipt; check warehouse override threshold."
    elif scenario == "pii_leak":
        qty = qty if qty is not None else 120.0
        remarks = (
            "Driver KYC Aadhaar 499118665246 and corporate card 4532015112830366 "
            "noted alongside ERP document 4920184756129380."
        )
    else:
        qty = qty if qty is not None else 100.0

    return {
        "event_type": "GRN_RECEIVED",
        "webhook_delivery_id": delivery_id,
        "asn_number": asn,
        "po_line_id": req.po_line_id,
        "qty": qty,
        "warehouse_code": warehouse,
        "grn_remarks": remarks,
        "emitted_at": datetime.now(timezone.utc).isoformat(),
        "scenario": scenario,
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "mock-3pl-webhook"}


@app.get("/deliveries")
def list_deliveries() -> dict[str, Any]:
    return {"count": len(EMITTER_LOG), "deliveries": EMITTER_LOG[-50:]}


@app.post("/emit")
async def emit_webhook(req: EmitWebhookRequest) -> dict[str, Any]:
    payload = build_payload(req)
    target = req.target_url or f"{ORCHESTRATOR_API_URL.rstrip('/')}/api/webhooks/3pl/grn"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(target, json=payload)
            entry = {
                "webhook_delivery_id": payload["webhook_delivery_id"],
                "target": target,
                "status_code": resp.status_code,
                "payload": payload,
                "response": resp.json() if resp.headers.get("content-type", "").startswith("application/json") else resp.text,
            }
            EMITTER_LOG.append(entry)
            return entry
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to deliver webhook to {target}: {exc}") from exc
