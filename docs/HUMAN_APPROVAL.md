# Human approval

When a policy answers `conditional`, the action waits for a named person. Only
that person's approval creates a receipt the broker will execute, and the
receipt carries the person's name inside its signature.

## How it works

1. The agent calls `POST /v1/attested/evaluate` with its customer key. The
   answer holds `approval.approval_id`.
2. The approver opens `/approve`, enters their own key, reads the action, and
   approves or refuses it.
3. The agent asks `GET /v1/approvals/{approval_id}`. Once approved, the answer
   holds the new receipt. The agent presents it to the broker or the sink before
   it expires. The normal expiry applies, such as 15 minutes for a vendor change
   and 2 minutes for a transfer.

Use the policy pack `finance_human_approval_v1` to make every vendor
bank-detail change, and every wire above 100,000, wait for a person.

## What it guarantees (tests in `tests/test_human_approval.py`)

- The agent's key cannot approve or appoint an approver. Only the full admin key can.
- An approver sees and decides only their own organisation's actions.
- The approved receipt covers exactly the action the person was shown. Any change is refused.
- One decision counts, even if two people decide at the same moment.
- The policy is checked again at approval. A stricter rule, a revoked request,
  a removed approver or the kill switch stops it.
- Receipts issued before this feature stay valid.

## What it does not do yet

- **No proof of who holds the key.** Anyone with an approver's key can approve
  as that person. Passkeys (WebAuthn) or company sign-in would fix this.
- One approval is enough. There is no "two people must agree" rule.
- No email or phone alert. The approver has to open the page.
- Only `/v1/attested/evaluate` can ask for a person. `/v1/runtime/evaluate` answers `hold` as before.
- Only customers with their own key can use it. The shared keys and the public demonstration cannot.

## Data

The waiting action is kept in the database so that the person can read it. It
is deleted when it is decided. If nobody decides, it expires after 24 hours
(`CYRADUCT_APPROVAL_WINDOW_SECONDS`) and is deleted the next time approvals are
used. Encrypted backups made while it waited still contain it. Receipts and the
audit log never hold the action's parameters, only their hash.

## Setting up an approver (full admin key)

`POST /v1/admin/tenants/{tenant_id}/approvers` with `{"name": "Full Name"}`.
The `approver_key` is shown once. Give it to that person only, over a secure channel.
To remove them: `POST /v1/admin/approvers/{approver_id}/revoke`.
