"""
Admin — kill switch and audit log.

Directly answers: "who has the power to turn Cyraduct off, and is that
logged?" The kill switch writes into the same hash-chained audit log as
every other event, so its use is exactly as tamper-evident as everything
else in the system.

The kill switch is reachable ONLY with the full admin key — never the
scoped test key (see app/auth.py). Cyraduct has no separate staging
environment, so the kill switch can halt the live service for every real
caller; that capability is deliberately kept out of reach of any
external/automated test harness, however well-intentioned.
"""
import json
from fastapi import APIRouter, HTTPException, Header, Request
from pydantic import BaseModel, Field
from typing import Optional
from .. import storage, auth, config, crypto
from ..rate_limit import client_address

router = APIRouter(prefix="/v1/admin", tags=["admin"])


class KillSwitchRequest(BaseModel):
    active: bool
    reason: Optional[str] = None


@router.post("/kill-switch")
def set_kill_switch(body: KillSwitchRequest, x_cyraduct_admin_key: Optional[str] = Header(None)):
    auth.require_full_admin(x_cyraduct_admin_key)  # full admin only — never the test key
    storage.set_kill_switch(body.active, body.reason)
    storage.append_audit("kill_switch_changed", {"active": body.active, "reason": body.reason})
    return {"active": body.active, "reason": body.reason}


@router.get("/kill-switch")
def get_kill_switch(x_cyraduct_admin_key: Optional[str] = Header(None)):
    auth.require_full_admin(x_cyraduct_admin_key)
    return storage.get_kill_switch()


def _entry_agent_id(entry: dict) -> Optional[str]:
    try:
        detail = json.loads(entry.get("detail", "{}"))
    except (json.JSONDecodeError, TypeError):
        return None
    return detail.get("agent_id")


@router.get("/audit-log")
def audit_log(limit: int = 200, x_cyraduct_admin_key: Optional[str] = Header(None)):
    result = auth.check_admin_or_test_key(x_cyraduct_admin_key)
    if not result.authenticated:
        raise HTTPException(status_code=401, detail="Invalid or missing admin/test key")

    entries = storage.get_audit_log(limit=limit)

    if result.is_full_admin:
        return {"chain_valid": storage.verify_audit_chain(), "entries": entries}

    # Test key: only entries whose agent_id is in the test namespace.
    # Chain validity itself is reported (doesn't leak entry content), but
    # the entries returned are filtered.
    filtered = [
        e for e in entries
        if (aid := _entry_agent_id(e)) and auth.is_test_namespace(aid) and "tenant_id" not in json.loads(e["detail"])
    ]
    return {"chain_valid": storage.verify_audit_chain(), "entries": filtered, "note": "filtered to test namespace (scoped test key)"}


class TenantCreateRequest(BaseModel):
    name: str


@router.post("/tenants")
def create_tenant(body: TenantCreateRequest, x_cyraduct_admin_key: Optional[str] = Header(None)):
    """Provision a tenant. The API key is returned exactly once; only its
    hash is stored. Full admin only."""
    auth.require_full_admin(x_cyraduct_admin_key)
    tenant = storage.create_tenant(body.name.strip()[:120] or "unnamed")
    storage.append_audit("tenant_created", {"tenant_id": tenant["tenant_id"], "name": tenant["name"]})
    return tenant


@router.get("/tenants")
def list_tenants(x_cyraduct_admin_key: Optional[str] = Header(None)):
    auth.require_full_admin(x_cyraduct_admin_key)
    return {"tenants": storage.list_tenants()}


@router.post("/tenants/{tenant_id}/rotate-key")
def rotate_tenant_key(tenant_id: str, x_cyraduct_admin_key: Optional[str] = Header(None)):
    """Replace a lost or leaked key. The new key is returned exactly once."""
    auth.require_full_admin(x_cyraduct_admin_key)
    api_key = storage.rotate_tenant_key(tenant_id)
    if not api_key:
        raise HTTPException(status_code=404, detail="Tenant not found")
    storage.append_audit("tenant_key_rotated", {"tenant_id": tenant_id})
    return {"tenant_id": tenant_id, "api_key": api_key}


@router.post("/tenants/{tenant_id}/revoke")
def revoke_tenant(tenant_id: str, x_cyraduct_admin_key: Optional[str] = Header(None)):
    """Disable a tenant's key and revoke every receipt it holds."""
    auth.require_full_admin(x_cyraduct_admin_key)
    if not storage.revoke_tenant(tenant_id):
        raise HTTPException(status_code=404, detail="Tenant not found")
    storage.append_audit("tenant_revoked", {"tenant_id": tenant_id})
    return {"tenant_id": tenant_id, "revoked": True}


class ApproverCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)


@router.post("/tenants/{tenant_id}/approvers")
def create_approver(tenant_id: str, body: ApproverCreateRequest, x_cyraduct_admin_key: Optional[str] = Header(None)):
    """Add a person who may approve this customer's actions. Full admin only:
    the customer's own API key is held by the agent, and an agent must not be
    able to appoint its own approver. The key is returned exactly once."""
    auth.require_full_admin(x_cyraduct_admin_key)
    approver = storage.create_approver(tenant_id, body.name.strip())
    if not approver:
        raise HTTPException(status_code=404, detail="Tenant not found")
    storage.append_audit("approver_created", {"tenant_id": tenant_id, "approver_id": approver["approver_id"]})
    return approver


@router.get("/tenants/{tenant_id}/approvers")
def list_approvers(tenant_id: str, x_cyraduct_admin_key: Optional[str] = Header(None)):
    auth.require_full_admin(x_cyraduct_admin_key)
    return {"approvers": storage.list_approvers(tenant_id)}


@router.post("/approvers/{approver_id}/revoke")
def revoke_approver(approver_id: str, x_cyraduct_admin_key: Optional[str] = Header(None)):
    """Stop a person from approving. Receipts they already approved stay valid until they expire."""
    auth.require_full_admin(x_cyraduct_admin_key)
    if not storage.revoke_approver(approver_id):
        raise HTTPException(status_code=404, detail="Approver not found")
    storage.append_audit("approver_revoked", {"approver_id": approver_id})
    return {"approver_id": approver_id, "revoked": True}


@router.get("/posture")
def security_posture(request: Request, x_cyraduct_admin_key: Optional[str] = Header(None)):
    """Read-only deployment self-check for operators. Reports booleans and
    names only -- never a secret value -- so it is safe to paste into a
    ticket. Lets you confirm production configuration with one request and
    without any startup-crash risk."""
    auth.require_full_admin(x_cyraduct_admin_key)
    findings = []
    if config.ENVIRONMENT != "production":
        findings.append("CYRADUCT_ENV is not 'production'")
    if config.ADMIN_API_KEY in {"", "dev-insecure-admin-key"}:
        findings.append("admin key is the insecure default")
    if config.SIGNING_SECRET in {"", "dev-insecure-secret-change-me"}:
        findings.append("signing secret is the insecure default")
    if crypto.key_source() != "env":
        findings.append("signing key is not supplied via CYRADUCT_PRIVATE_KEY_B64 (may rotate on redeploy)")
    if not config.CLIENT_IP_HEADER:
        findings.append("rate limits key on the socket address; behind a proxy this may be shared by all callers")
    return {
        "environment": config.ENVIRONMENT,
        "admin_key_is_default": config.ADMIN_API_KEY in {"", "dev-insecure-admin-key"},
        "signing_secret_is_default": config.SIGNING_SECRET in {"", "dev-insecure-secret-change-me"},
        "signing_key_source": crypto.key_source(),
        "service_keys_configured": {
            "attested": bool(config.ATTESTED_API_KEY),
            "runtime": bool(config.RUNTIME_API_KEY),
            "broker": bool(config.BROKER_API_KEY),
        },
        "test_key_configured": bool(config.TEST_ADMIN_KEY),
        "client_ip_header": config.CLIENT_IP_HEADER or None,
        "client_ip_seen_by_rate_limiter": client_address(request),
        "socket_peer": request.client.host if request.client else None,
        "forwarded_headers_present": {
            h: bool(request.headers.get(h))
            for h in ("x-forwarded-for", "x-real-ip", "x-forwarded-proto", "forwarded")
        },
        "tenants": len(storage.list_tenants()),
        "findings": findings,
        "ready_for_production": not findings,
    }
