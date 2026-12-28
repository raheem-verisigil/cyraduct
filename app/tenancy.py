"""
Customers (tenants).

Each customer signs in with its own API key in the X-Cyraduct-Api-Key header.
Only a hash of the key is stored. Receipts issued with that key belong to that
customer, and to everyone else they look as if they do not exist.

A customer key also takes the place of the shared service keys, so a customer
never has to be given a key that works for other customers.
"""
from typing import Optional
from fastapi import Header, HTTPException

from . import storage


def current_tenant(x_cyraduct_api_key: Optional[str] = Header(None)) -> Optional[str]:
    """The customer making the call, or None without a key. A wrong key is refused."""
    if not x_cyraduct_api_key:
        return None
    tenant_id = storage.get_tenant_id_by_key(x_cyraduct_api_key)
    if tenant_id is None:
        raise HTTPException(status_code=401, detail="Invalid or revoked API key")
    return tenant_id


def audit_tag(tenant: Optional[str]) -> dict:
    return {"tenant_id": tenant} if tenant else {}
