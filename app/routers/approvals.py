"""
Human approval.

When a policy answers "conditional", the action waits for a named person. The
person signs in with their own approver key, reads the action, and approves or
refuses it. Only an approval produces a receipt that the broker will execute,
and that receipt names the person inside its signature.

The agent's API key can ask and look up the answer. It can never approve.
"""
import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .. import policy_engine, receipts, storage
from ..models import ActionRequest, ApprovalInfo
from ..rate_limit import limiter
from ..tenancy import current_tenant


router = APIRouter(tags=["approvals"])


class DecisionBody(BaseModel):
    reason: Optional[str] = Field(None, max_length=500)


def current_approver(x_cyraduct_approver_key: Optional[str] = Header(None)) -> dict:
    approver = storage.get_approver_by_key(x_cyraduct_approver_key) if x_cyraduct_approver_key else None
    if not approver:
        raise HTTPException(status_code=401, detail="Invalid or missing approver key")
    return approver


@router.get("/v1/approvals/pending")
@limiter.limit("60/minute")
def pending(request: Request, approver: dict = Depends(current_approver)):
    """Everything that waits for a person at this approver's organisation."""
    items = []
    for row in storage.list_pending_approvals(approver["tenant_id"]):
        receipt = storage.get_receipt(row["receipt_id"])
        if not receipt or receipt.revoked:
            continue
        items.append({
            "approval_id": row["receipt_id"],
            "requested_at": row["created_at"],
            "expires_at": row["expires_at"],
            "why_a_person_is_needed": receipt.policy.reasons,
            "action": json.loads(row["request"]),
            "action_hash": receipt.action_hash,
        })
    return {"approver": approver["name"], "pending": items}


@router.get("/v1/approvals/{approval_id}")
@limiter.limit("300/minute")
def status(request: Request, approval_id: str, tenant: Optional[str] = Depends(current_tenant)):
    """For the agent: has a person decided? An approval comes with the receipt to execute."""
    if not tenant:
        raise HTTPException(status_code=401, detail="API key required")
    row = storage.get_approval_request(approval_id, tenant)
    if not row:
        raise HTTPException(status_code=404, detail="Approval not found")
    approved = storage.get_receipt(row["approved_receipt_id"]) if row["approved_receipt_id"] else None
    return {
        "approval_id": approval_id,
        "status": row["status"],
        "expires_at": row["expires_at"],
        "decided_at": row["decided_at"],
        "receipt": approved.model_dump() if approved else None,
    }


@router.post("/v1/approvals/{approval_id}/approve")
@limiter.limit("30/minute")
def approve(request: Request, approval_id: str, body: DecisionBody, approver: dict = Depends(current_approver)):
    tenant = approver["tenant_id"]
    kill = storage.get_kill_switch()
    if kill["active"]:
        raise HTTPException(status_code=503, detail=f"Cyraduct kill switch is active: {kill['reason']}")

    row, asked = _open_request(approval_id, tenant)
    req = ActionRequest.model_validate_json(row["request"])
    # The rules may have become stricter while the action waited.
    decision = policy_engine.evaluate(req)
    if decision.decision == "deny":
        raise HTTPException(status_code=409, detail="The policy now refuses this action: " + "; ".join(decision.reasons))

    receipt = receipts.issue_receipt(
        req, asked.action_id, "allow", decision.policy_pack, decision.policy_pack_version,
        decision.matched_rules, decision.reasons,
        prev_receipt_hash=storage.get_last_receipt_hash(req.agent_id, tenant_id=tenant),
        approval=ApprovalInfo(
            approver_id=approver["approver_id"], approver_name=approver["name"],
            approved_at=datetime.now(timezone.utc).isoformat(),
            requested_receipt_id=approval_id, reason=body.reason,
        ),
    )
    # The person must have approved exactly what the agent asked for.
    if receipt.action_hash != asked.action_hash:
        raise HTTPException(status_code=409, detail="The waiting action does not match its receipt")
    if not storage.decide_approval(approval_id, tenant, approver["approver_id"], receipt):
        raise HTTPException(status_code=409, detail="This action has already been decided")
    storage.append_audit("approval_granted", {
        "tenant_id": tenant, "agent_id": req.agent_id, "approver_id": approver["approver_id"],
        "receipt_id": approval_id, "approved_receipt_id": receipt.receipt_id,
    })
    return {"approval_id": approval_id, "status": "approved", "receipt": receipt.model_dump()}


@router.post("/v1/approvals/{approval_id}/refuse")
@limiter.limit("30/minute")
def refuse(request: Request, approval_id: str, body: DecisionBody, approver: dict = Depends(current_approver)):
    tenant = approver["tenant_id"]
    _, asked = _open_request(approval_id, tenant)
    if not storage.decide_approval(approval_id, tenant, approver["approver_id"]):
        raise HTTPException(status_code=409, detail="This action has already been decided")
    storage.append_audit("approval_refused", {
        "tenant_id": tenant, "agent_id": asked.agent.agent_id, "approver_id": approver["approver_id"],
        "receipt_id": approval_id, "reason": body.reason,
    })
    return {"approval_id": approval_id, "status": "refused"}


def _open_request(approval_id: str, tenant: str):
    row = storage.get_approval_request(approval_id, tenant)
    asked = storage.get_receipt(approval_id) if row else None
    if not row or not asked:
        raise HTTPException(status_code=404, detail="Approval not found")
    if row["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"This action is already {row['status']}")
    if asked.revoked:
        raise HTTPException(status_code=409, detail="The request was revoked")
    return row, asked


_PAGE = (Path(__file__).resolve().parent.parent / "approve.html").read_text(encoding="utf-8")


def _csp_hash(tag: str) -> str:
    code = _PAGE.split(f"<{tag}>", 1)[1].split(f"</{tag}>", 1)[0]
    return "'sha256-" + base64.b64encode(hashlib.sha256(code.encode()).digest()).decode() + "'"


_PAGE_HEADERS = {
    "Content-Security-Policy": (
        f"default-src 'none'; connect-src 'self'; script-src {_csp_hash('script')}; style-src {_csp_hash('style')}; "
        "form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


@router.get("/approve", response_class=HTMLResponse, include_in_schema=False)
def approval_page():
    return HTMLResponse(_PAGE, headers=_PAGE_HEADERS)
