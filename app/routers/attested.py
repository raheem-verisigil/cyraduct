"""
Tier 2 — Attested.

Cyraduct is not in the execution path, but a compliant sink MUST call
/verify and refuse to act without a valid, unexpired, unrevoked receipt.
This is the recommended default tier for most consequential-action
deployments (see positioning language).
"""
from fastapi import APIRouter, Depends, HTTPException, Header, Request
from typing import Optional
from ..models import ActionRequest, VerifyResult, new_id
from .. import config, policy_engine, receipts, storage, auth
from ..rate_limit import limiter
from ..tenancy import audit_tag, current_tenant, require_quota

router = APIRouter(prefix="/v1/attested", tags=["attested"])


@router.post("/evaluate")
@limiter.limit("60/minute")
def evaluate(
    request: Request,
    req: ActionRequest,
    x_cyraduct_attested_key: Optional[str] = Header(None),
    tenant: Optional[str] = Depends(current_tenant),
):
    if not tenant:
        auth.require_receipt_issuer(x_cyraduct_attested_key, req.agent_id)
    return authorize(req, tenant)


def authorize(req: ActionRequest, tenant: Optional[str]) -> dict:
    """Evaluate an action for a caller who has already been identified."""
    require_quota(tenant)
    kill = storage.get_kill_switch()
    if kill["active"]:
        storage.append_audit("attested_blocked_kill_switch", {"agent_id": req.agent_id, "reason": kill["reason"]})
        raise HTTPException(status_code=503, detail=f"Cyraduct kill switch is active: {kill['reason']}")

    action_id = new_id("act")
    decision = policy_engine.evaluate(req)

    result = {"action_id": action_id, "decision": decision.model_dump(), "receipt": None}

    if decision.decision in ("allow", "conditional"):
        prev_hash = storage.get_last_receipt_hash(req.agent_id, tenant_id=tenant)
        receipt = receipts.issue_receipt(
            req, action_id, decision.decision, decision.policy_pack, decision.policy_pack_version,
            decision.matched_rules, decision.reasons, prev_receipt_hash=prev_hash,
        )
        storage.save_receipt(receipt, tenant_id=tenant)
        result["receipt"] = receipt.model_dump()

        if tenant and decision.decision == "conditional":
            # Assurance facts are derived again from the signed record when a person approves.
            result["approval"] = storage.create_approval_request(
                receipt.receipt_id, tenant, req.model_dump_json(exclude={"evidence_assurance"}),
                config.APPROVAL_WINDOW_SECONDS,
            )

    storage.append_audit("attested_evaluate", {
        "action_id": action_id,
        "agent_id": req.agent_id,
        "action_type": req.action_type,
        "decision": decision.decision,
        "receipt_id": result["receipt"]["receipt_id"] if result["receipt"] else None,
        **audit_tag(tenant),
    })
    return result


@router.get("/verify/{receipt_id}", response_model=VerifyResult)
@limiter.limit("300/minute")
def verify(request: Request, receipt_id: str, tenant: Optional[str] = Depends(current_tenant)):
    """Called by the sink (bank API, infra control plane, EHR, etc.) before
    it executes the action. This is the actual enforcement point in Tier 2.
    Higher limit than /evaluate since a real sink may call this on every
    single downstream action it handles, not just once per agent decision.
    Verification uses this instance's own key by default; an external,
    independent verifier should instead fetch /v1/public-key and check the
    signature itself (see verify_receipt.py)."""
    receipt = storage.get_receipt(receipt_id)
    # A customer's receipt does not exist for any other caller.
    if not receipt or storage.get_receipt_tenant(receipt_id) != tenant:
        return VerifyResult(valid=False, reason="receipt_not_found")
    if receipt.revoked:
        return VerifyResult(valid=False, reason="receipt_revoked", receipt=receipt)
    if not receipts.verify_signature(receipt):
        return VerifyResult(valid=False, reason="signature_invalid", receipt=receipt)
    if receipts.is_expired(receipt):
        return VerifyResult(valid=False, reason="receipt_expired", receipt=receipt)

    storage.append_audit("receipt_verified", {"receipt_id": receipt_id, **audit_tag(tenant)})
    return VerifyResult(valid=True, reason="ok", receipt=receipt)


@router.post("/revoke/{receipt_id}")
@limiter.limit("30/minute")
def revoke(
    request: Request,
    receipt_id: str,
    x_cyraduct_admin_key: Optional[str] = Header(None),
    tenant: Optional[str] = Depends(current_tenant),
):
    """Customer key: its own receipts. Full admin key: any receipt. Test key:
    only test-namespace receipts that belong to no customer (see app/auth.py)."""
    existing = storage.get_receipt(receipt_id)
    owner = storage.get_receipt_tenant(receipt_id) if existing else None
    if tenant and not x_cyraduct_admin_key:
        if not existing or owner != tenant:
            raise HTTPException(status_code=404, detail="Receipt not found")
        storage.revoke_receipt(receipt_id)
        storage.append_audit("receipt_revoked", {"receipt_id": receipt_id, "scope": "single", "tenant_id": tenant})
        return {"receipt_id": receipt_id, "revoked": True}
    if not existing:
        # Still enforce auth before revealing not-found, to avoid using this
        # endpoint as an unauthenticated receipt-existence oracle.
        auth.require_admin_or_scoped_test(x_cyraduct_admin_key, target_agent_id="")
        raise HTTPException(status_code=404, detail="Receipt not found")

    auth.require_admin_or_scoped_test(x_cyraduct_admin_key, target_agent_id="" if owner else existing.agent.agent_id)

    ok = storage.revoke_receipt(receipt_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Receipt not found")
    storage.append_audit("receipt_revoked", {"receipt_id": receipt_id, "scope": "single"})
    return {"receipt_id": receipt_id, "revoked": True}


@router.post("/revoke-agent/{agent_id}")
@limiter.limit("30/minute")
def revoke_agent(
    request: Request,
    agent_id: str,
    reason: Optional[str] = None,
    x_cyraduct_admin_key: Optional[str] = Header(None),
    tenant: Optional[str] = Depends(current_tenant),
):
    """Fleet/agent-scoped revocation: invalidate every currently-active
    receipt this agent holds. Customer key: its own receipts only. Full admin
    key: any agent, across customers. Test key: only agents in the test
    namespace, and never a customer's receipts."""
    if tenant and not x_cyraduct_admin_key:
        count = storage.revoke_by_agent(agent_id, tenant_id=tenant)
    else:
        tenant = None
        auth.require_admin_or_scoped_test(x_cyraduct_admin_key, target_agent_id=agent_id)
        full_admin = auth.check_admin_or_test_key(x_cyraduct_admin_key).is_full_admin
        count = storage.revoke_by_agent(agent_id, unowned_only=not full_admin)
    storage.append_audit("receipt_revoked", {
        "agent_id": agent_id, "scope": "agent", "count": count, "reason": reason, **audit_tag(tenant),
    })
    return {"agent_id": agent_id, "revoked_count": count, "reason": reason}
