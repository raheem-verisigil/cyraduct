# Tenant isolation — operator guide

Status: implemented and always on. Nothing changes for a caller without a
customer key: the public demonstration needs none, and the shared service keys
(`X-Cyraduct-Attested-Key`, `-Runtime-Key`, `-Broker-Key`) keep working for you.
Never give a shared service key to a customer; give each customer its own key.

## What it guarantees (tests in `tests/test_tenant_isolation.py`)

- A receipt issued to customer A cannot be verified, executed, read, listed or
  revoked by customer B, by a caller without a key, or with the scoped test
  key. The answer is the same as for a receipt that does not exist.
- Per-agent hash chains are separate, even if two customers use the same `agent_id`.
- Keys are shown once and stored only as SHA-256 hashes.
- A key can be replaced without touching the customer's receipts.
- Revoking a customer disables its key and revokes all its receipts.

Ownership is stored beside the receipt, outside the signed claims, so existing
receipts and `verify_receipt.py` keep working.

## What it does not do yet

- The audit log is one global hash chain. Entries carry `tenant_id`, but only
  the full admin key can read them.
- Evidence registration is admin-only and has no owner.
- Policy packs and the kill switch are shared by all customers.
- Rate limits count per address, not per customer.
- The database does not enforce the separation itself; the application does.
- **Online verification of a customer's receipt needs that customer's key.**
  A sink run by someone else should check the signature with `/v1/public-key`.
  That does not show whether the receipt was revoked or already used.

## Adding a customer (full admin key)

`POST /v1/admin/tenants` with `{"name": "Customer name"}`. The `api_key` in the
answer is shown once. Send it over a secure channel, never by email or chat.
The customer sends it as `X-Cyraduct-Api-Key` on every call.

- Lost or leaked key: `POST /v1/admin/tenants/{tenant_id}/rotate-key`
- Customer leaves: `POST /v1/admin/tenants/{tenant_id}/revoke`
- Configuration check without secrets: `GET /v1/admin/posture`
