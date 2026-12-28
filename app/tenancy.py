"""
Customers (tenants).

Each customer signs in with its own API key in the X-Cyraduct-Api-Key header.
Only a hash of the key is stored. Receipts issued with that key belong to that
customer, and to everyone else they look as if they do not exist.

A customer key also takes the place of the shared service keys, so a customer
never has to be given a key that works for other customers.
"""
from datetime import datetime, timezone
from typing import Optional
from fastapi import Header, HTTPException

from . import config, storage


def current_tenant(x_cyraduct_api_key: Optional[str] = Header(None)) -> Optional[str]:
    """The customer making the call, or None without a key. A wrong key is refused."""
    if not x_cyraduct_api_key:
        return None
    tenant_id = storage.get_tenant_id_by_key(x_cyraduct_api_key)
    if tenant_id is None:
        raise HTTPException(status_code=401, detail="Invalid or revoked API key")
    return tenant_id


def require_quota(tenant: Optional[str]) -> None:
    """A free trial has a monthly limit. Other customers do not."""
    if not tenant or not storage.is_trial(tenant):
        return
    month = datetime.now(timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if storage.receipts_issued_since(tenant, month.isoformat()) >= config.TRIAL_RECEIPTS_PER_MONTH:
        raise HTTPException(status_code=429, detail="This month's free trial limit is used up. Write to hello@cyraduct.com to continue.")


def audit_tag(tenant: Optional[str]) -> dict:
    return {"tenant_id": tenant} if tenant else {}
