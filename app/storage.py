"""
Storage layer.

Uses SQLAlchemy Core so the same code runs against SQLite (local dev,
zero setup) or Postgres (production — set CYRADUCT_DATABASE_URL to a
Railway Postgres connection string). This replaces the earlier
SQLite-only implementation; nothing in the routers changed, since every
function here keeps its exact original signature.

Why this matters: SQLite on Railway lives on ephemeral local disk — every
redeploy silently wipes receipts, evidence, and the audit log. Postgres
(via Railway's Postgres plugin, or any managed Postgres) persists across
redeploys, which is the actual requirement once anyone relies on a
receipt being retrievable later.

The audit log is hash-chained: each entry embeds the hash of the previous
entry, so any tampering with history breaks the chain and is detectable.
Receipts are additionally chained per-agent (prev_receipt_hash), and that
chain link is itself covered by the receipt's Ed25519 signature.
"""
import hashlib
import secrets
import json
import os
import threading
from datetime import datetime, timezone, timedelta
from typing import Optional, List

from sqlalchemy import (
    create_engine, MetaData, Table, Column, String, Integer, Text, select,
    insert, update, delete as sa_delete, desc, asc, text, func,
)
from sqlalchemy.pool import NullPool
from sqlalchemy import (
    create_engine, MetaData, Table, Column, String, Integer, Text, select,
    insert, update, delete as sa_delete, desc, asc, text,
)

from sqlalchemy import inspect
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .models import Receipt, EvidencePackage, PartnerSubmission, AnalyticsEvent, new_id
from .audit_anchor import anchor_latest_hash

_DATABASE_URL = os.environ.get("CYRADUCT_DATABASE_URL", "sqlite:///./cyraduct.db")

_engine_kwargs = {
    "future": True,
}

if _DATABASE_URL.startswith("sqlite"):
    _engine_kwargs["connect_args"] = {
        "check_same_thread": False,
    }
    # Important on Windows test environments:
    # prevents pooled SQLite file handles keeping temp DB files locked.
    from sqlalchemy.pool import NullPool
    _engine_kwargs["poolclass"] = NullPool

_engine = create_engine(_DATABASE_URL, **_engine_kwargs)

_is_sqlite = _engine.dialect.name == "sqlite"

_lock = threading.Lock()

metadata = MetaData()

receipts_table = Table(
    "receipts", metadata,
    Column("receipt_id", String, primary_key=True),
    Column("agent_id", String, nullable=False, index=True),
    Column("issued_at", String, nullable=False, index=True),
    Column("consequence_class", String),
    Column("data", Text, nullable=False),
    Column("revoked", Integer, nullable=False, default=0),
    Column("consumed_at", String, nullable=True),
    Column("tenant_id", String, nullable=True, index=True),
)

audit_log_table = Table(
    "audit_log", metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("timestamp", String, nullable=False),
    Column("event_type", String, nullable=False),
    Column("detail", Text, nullable=False),
    Column("prev_hash", String, nullable=False),
    Column("entry_hash", String, nullable=False),
)

kill_switch_table = Table(
    "kill_switch", metadata,
    Column("id", Integer, primary_key=True),
    Column("active", Integer, nullable=False, default=0),
    Column("reason", Text),
)

evidence_table = Table(
    "evidence", metadata,
    Column("evidence_id", String, primary_key=True),
    Column("data", Text, nullable=False),
)

partners_table = Table(
    "partners", metadata,
    Column("id", String, primary_key=True),
    Column("name", String, nullable=False),
    Column("company", String, nullable=False),
    Column("email", String, nullable=False, index=True),
    Column("role", String, nullable=True),
    Column("partner_type", String, nullable=False),
    Column("message", Text, nullable=False),
    Column("created_at", String, nullable=False, index=True),
    Column("status", String, nullable=False, default="new"),
    Column("utm_source", String, nullable=True),
    Column("utm_medium", String, nullable=True),
    Column("utm_campaign", String, nullable=True),
    Column("utm_content", String, nullable=True),
    Column("landing_path", String, nullable=True),
    Column("notification_status", String, nullable=False, default="pending"),
    Column("notified_at", String, nullable=True),
    Column("notification_error", Text, nullable=True),
)

analytics_events_table = Table(
    "analytics_events", metadata,
    Column("id", String, primary_key=True),
    Column("event", String, nullable=False, index=True),
    Column("properties", Text, nullable=False),
    Column("created_at", String, nullable=False, index=True),
)

agent_chain_table = Table(
    "agent_chain", metadata,
    Column("agent_id", String, primary_key=True),
    Column("last_receipt_hash", String, nullable=False),
)


tenants_table = Table(
    "tenants", metadata,
    Column("tenant_id", String, primary_key=True),
    Column("name", String, nullable=False),
    Column("key_hash", String, nullable=False, unique=True, index=True),
    Column("created_at", String, nullable=False),
    Column("revoked", Integer, nullable=False, default=0),
    Column("plan", String, nullable=True),  # "trial" for a free sign-up, empty for a customer you added
    Column("contact_email", String, nullable=True),  # as typed at sign-up, not verified
)


approvers_table = Table(
    "approvers", metadata,
    Column("approver_id", String, primary_key=True),
    Column("tenant_id", String, nullable=False, index=True),
    Column("name", String, nullable=False),
    Column("key_hash", String, nullable=False, unique=True, index=True),
    Column("created_at", String, nullable=False),
    Column("revoked", Integer, nullable=False, default=0),
)

# An action that waits for a person. `request` holds the action itself, so that
# the person can read it. It is deleted as soon as the action is decided or expires.
approval_requests_table = Table(
    "approval_requests", metadata,
    Column("receipt_id", String, primary_key=True),
    Column("tenant_id", String, nullable=False, index=True),
    Column("request", Text, nullable=True),
    Column("status", String, nullable=False),
    Column("created_at", String, nullable=False),
    Column("expires_at", String, nullable=False),
    Column("decided_at", String, nullable=True),
    Column("decided_by", String, nullable=True),
    Column("approved_receipt_id", String, nullable=True),
)


def init_db():
    metadata.create_all(_engine)
    _migrate_add_consumed_at_column()
    _add_missing_column("receipts", "tenant_id")
    _add_missing_column("tenants", "plan")
    _add_missing_column("tenants", "contact_email")
    with _engine.begin() as conn:
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_receipts_tenant_id ON receipts (tenant_id)")
    _migrate_partner_attribution_columns()
    with _engine.begin() as conn:
        exists = conn.execute(
            select(kill_switch_table.c.id).where(kill_switch_table.c.id == 1)
        ).fetchone()
        if not exists:
            conn.execute(insert(kill_switch_table).values(id=1, active=0, reason=None))


def save_partner_submission(submission: PartnerSubmission) -> dict:
    """Persist a partner request and return the notification-ready record."""
    partner_id = new_id("partner")
    created_at = datetime.now(timezone.utc).isoformat()
    record = {
        "id": partner_id,
        "name": submission.name,
        "company": submission.company,
        "email": submission.email,
        "role": submission.role,
        "partner_type": submission.partner_type,
        "message": submission.message,
        "created_at": created_at,
        "status": "new",
        "utm_source": submission.utm_source,
        "utm_medium": submission.utm_medium,
        "utm_campaign": submission.utm_campaign,
        "utm_content": submission.utm_content,
        "landing_path": submission.landing_path,
        "notification_status": "pending",
        "notified_at": None,
        "notification_error": None,
    }
    with _lock, _engine.begin() as conn:
        conn.execute(insert(partners_table).values(**record))
    return record


def update_partner_notification(partner_id: str, status: str, error: Optional[str] = None) -> None:
    with _lock, _engine.begin() as conn:
        conn.execute(
            update(partners_table).where(partners_table.c.id == partner_id).values(
                notification_status=status,
                notified_at=datetime.now(timezone.utc).isoformat() if status == "sent" else None,
                notification_error=error[:1000] if error else None,
            )
        )


def list_partner_submissions(limit: int = 100) -> list[dict]:
    with _lock, _engine.begin() as conn:
        rows = conn.execute(
            select(partners_table).order_by(desc(partners_table.c.created_at)).limit(max(1, min(limit, 500)))
        ).mappings().all()
    return [dict(row) for row in rows]


def purge_expired_partner_data(retention_days: int) -> dict[str, int]:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    with _lock, _engine.begin() as conn:
        partner_result = conn.execute(sa_delete(partners_table).where(partners_table.c.created_at < cutoff))
        event_result = conn.execute(sa_delete(analytics_events_table).where(analytics_events_table.c.created_at < cutoff))
    return {"partners_deleted": partner_result.rowcount or 0, "analytics_events_deleted": event_result.rowcount or 0}


def save_analytics_event(event: AnalyticsEvent) -> None:
    record = {
        "id": new_id("event"),
        "event": event.event,
        "properties": json.dumps(event.properties, separators=(",", ":"), sort_keys=True),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock, _engine.begin() as conn:
        conn.execute(insert(analytics_events_table).values(**record))


def _migrate_add_consumed_at_column():
    """metadata.create_all() only creates missing TABLES, never adds
    columns to a table that already exists -- so a pre-existing
    deployment's receipts table (e.g. the live Railway database) needs
    this column added explicitly. ALTER TABLE ... ADD COLUMN is
    supported identically by SQLite and Postgres, so one statement
    covers both backends.

    Safe to run on every startup: if the table was just freshly created
    by create_all() above, it already has this column and the ALTER
    fails with "duplicate column" (SQLite) or a similar error
    (Postgres) -- that failure is the expected, normal case after the
    first successful migration, so it's swallowed rather than raised."""
    try:
        with _engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE receipts ADD COLUMN consumed_at VARCHAR")
    except Exception:
        pass


def _add_missing_column(table: str, column: str):
    """Add a nullable text column to a table that an earlier version created.
    The web service and the backup job may both do this at once, so a failure
    only matters if the column is still missing afterwards. Then it must stop
    the start-up, because the code cannot work without it."""
    def missing() -> bool:
        return column not in {c["name"] for c in inspect(_engine).get_columns(table)}

    if missing():
        try:
            with _engine.begin() as conn:
                conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {column} VARCHAR")
        except Exception:
            if missing():
                raise


def _migrate_partner_attribution_columns():
    """Add nullable attribution fields to pre-existing partner tables."""
    for column in ("utm_source", "utm_medium", "utm_campaign", "utm_content", "landing_path", "notification_status", "notified_at", "notification_error"):
        try:
            with _engine.begin() as conn:
                conn.exec_driver_sql(f"ALTER TABLE partners ADD COLUMN {column} VARCHAR")
        except Exception:
            pass
    try:
        with _engine.begin() as conn:
            conn.execute(
                text("UPDATE partners SET notification_status = 'pending' WHERE notification_status IS NULL")
            )
    except Exception:
        pass


def _upsert_agent_chain(conn, agent_id: str, last_hash: str):
    if _is_sqlite:
        stmt = sqlite_insert(agent_chain_table).values(agent_id=agent_id, last_receipt_hash=last_hash)
        stmt = stmt.on_conflict_do_update(
            index_elements=["agent_id"], set_={"last_receipt_hash": last_hash}
        )
    else:
        stmt = pg_insert(agent_chain_table).values(agent_id=agent_id, last_receipt_hash=last_hash)
        stmt = stmt.on_conflict_do_update(
            index_elements=["agent_id"], set_={"last_receipt_hash": last_hash}
        )
    conn.execute(stmt)


def _chain_key(agent_id: str, tenant_id: Optional[str]) -> str:
    """Per-agent hash chains are namespaced by tenant so two tenants that
    happen to use the same agent_id cannot interleave or read each other's
    chain state. Legacy (no tenant) keeps the bare agent_id."""
    return agent_id if not tenant_id else f"{tenant_id}::{agent_id}"


def _write_receipt(conn, receipt: Receipt, tenant_id: Optional[str]):
    conn.execute(sa_delete(receipts_table).where(receipts_table.c.receipt_id == receipt.receipt_id))
    conn.execute(insert(receipts_table).values(
        receipt_id=receipt.receipt_id,
        agent_id=receipt.agent.agent_id,
        issued_at=receipt.issued_at,
        consequence_class=receipt.action.consequence_class,
        data=receipt.model_dump_json(),
        revoked=int(receipt.revoked),
        tenant_id=tenant_id,
    ))
    _upsert_agent_chain(conn, _chain_key(receipt.agent.agent_id, tenant_id), receipt.action_hash)


def save_receipt(receipt: Receipt, tenant_id: Optional[str] = None):
    with _lock, _engine.begin() as conn:
        _write_receipt(conn, receipt, tenant_id)


def get_last_receipt_hash(agent_id: str, tenant_id: Optional[str] = None) -> Optional[str]:
    with _lock, _engine.begin() as conn:
        row = conn.execute(
            select(agent_chain_table.c.last_receipt_hash).where(
                agent_chain_table.c.agent_id == _chain_key(agent_id, tenant_id)
            )
        ).fetchone()
        return row[0] if row else None


def get_receipt(receipt_id: str) -> Optional[Receipt]:
    with _lock, _engine.begin() as conn:
        row = conn.execute(
            select(receipts_table.c.data, receipts_table.c.revoked, receipts_table.c.consumed_at)
            .where(receipts_table.c.receipt_id == receipt_id)
        ).fetchone()
        if not row:
            return None
        r = Receipt.model_validate_json(row[0])
        r.revoked = bool(row[1])
        r.consumed_at = row[2]
        return r


def mark_receipt_consumed(receipt_id: str, consumed_at: str) -> bool:
    """Records that a receipt has been used for a successful broker
    execution. Only ever transitions None -> a timestamp -- the WHERE
    clause requiring consumed_at IS NULL makes this atomic against a
    race between two near-simultaneous execute calls for the same
    receipt: at most one of them can be the row that actually updates,
    which is what makes this a real replay guard rather than a
    best-effort check with a race window."""
    with _lock, _engine.begin() as conn:
        result = conn.execute(
            update(receipts_table)
            .where(receipts_table.c.receipt_id == receipt_id, receipts_table.c.consumed_at.is_(None))
            .values(consumed_at=consumed_at)
        )
        return result.rowcount > 0


def query_receipts(agent_id: Optional[str] = None, since: Optional[str] = None,
                    until: Optional[str] = None, limit: int = 100,
                    tenant_id: Optional[str] = None, unowned_only: bool = False) -> List[Receipt]:
    stmt = select(receipts_table.c.data, receipts_table.c.revoked)
    if agent_id:
        stmt = stmt.where(receipts_table.c.agent_id == agent_id)
    if tenant_id:
        stmt = stmt.where(receipts_table.c.tenant_id == tenant_id)
    if unowned_only:
        stmt = stmt.where(receipts_table.c.tenant_id.is_(None))
    if since:
        stmt = stmt.where(receipts_table.c.issued_at >= since)
    if until:
        stmt = stmt.where(receipts_table.c.issued_at <= until)
    stmt = stmt.order_by(desc(receipts_table.c.issued_at)).limit(limit)

    with _lock, _engine.begin() as conn:
        rows = conn.execute(stmt).fetchall()
        out = []
        for row in rows:
            r = Receipt.model_validate_json(row[0])
            r.revoked = bool(row[1])
            out.append(r)
        return out


def revoke_receipt(receipt_id: str) -> bool:
    with _lock, _engine.begin() as conn:
        result = conn.execute(
            update(receipts_table).where(receipts_table.c.receipt_id == receipt_id).values(revoked=1)
        )
        return result.rowcount > 0


def revoke_by_agent(agent_id: str, tenant_id: Optional[str] = None, unowned_only: bool = False) -> int:
    """tenant_id restricts this to one customer's receipts, unowned_only to
    receipts that belong to no customer. With neither, it covers everyone."""
    clauses = [receipts_table.c.agent_id == agent_id, receipts_table.c.revoked == 0]
    if tenant_id:
        clauses.append(receipts_table.c.tenant_id == tenant_id)
    if unowned_only:
        clauses.append(receipts_table.c.tenant_id.is_(None))
    with _lock, _engine.begin() as conn:
        result = conn.execute(update(receipts_table).where(*clauses).values(revoked=1))
        return result.rowcount


def get_receipt_tenant(receipt_id: str) -> Optional[str]:
    with _lock, _engine.begin() as conn:
        row = conn.execute(
            select(receipts_table.c.tenant_id).where(receipts_table.c.receipt_id == receipt_id)
        ).fetchone()
        return row[0] if row else None


def _hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode()).hexdigest()


def create_tenant(name: str, plan: Optional[str] = None, contact_email: Optional[str] = None) -> dict:
    """Creates a tenant and returns its API key ONCE. Only a SHA-256 hash of
    the key is stored; a lost key cannot be recovered, only replaced."""
    tenant_id = new_id("tnt")
    api_key = "cyr_" + secrets.token_urlsafe(32)
    with _lock, _engine.begin() as conn:
        conn.execute(insert(tenants_table).values(
            tenant_id=tenant_id, name=name, key_hash=_hash_api_key(api_key),
            created_at=datetime.now(timezone.utc).isoformat(), revoked=0, plan=plan, contact_email=contact_email,
        ))
    return {"tenant_id": tenant_id, "name": name, "api_key": api_key}


def get_tenant_id_by_key(api_key: str) -> Optional[str]:
    with _lock, _engine.begin() as conn:
        row = conn.execute(
            select(tenants_table.c.tenant_id, tenants_table.c.revoked)
            .where(tenants_table.c.key_hash == _hash_api_key(api_key))
        ).fetchone()
    if not row or row[1]:
        return None
    return row[0]


def is_trial(tenant_id: str) -> bool:
    with _lock, _engine.begin() as conn:
        return conn.execute(
            select(tenants_table.c.plan).where(tenants_table.c.tenant_id == tenant_id)
        ).scalar() == "trial"


def trials_started_since(since: str) -> int:
    with _lock, _engine.begin() as conn:
        return conn.execute(
            select(func.count()).select_from(tenants_table)
            .where(tenants_table.c.plan == "trial", tenants_table.c.created_at >= since)
        ).scalar()


def receipts_issued_since(tenant_id: str, since: str) -> int:
    with _lock, _engine.begin() as conn:
        return conn.execute(
            select(func.count()).select_from(receipts_table)
            .where(receipts_table.c.tenant_id == tenant_id, receipts_table.c.issued_at >= since)
        ).scalar()


def list_tenants() -> list:
    """Every customer, with how much they use the service."""
    t, r = tenants_table.c, receipts_table.c
    with _lock, _engine.begin() as conn:
        rows = conn.execute(
            select(t.tenant_id, t.name, t.created_at, t.revoked, t.plan, t.contact_email,
                   func.count(r.receipt_id).label("receipts"), func.max(r.issued_at).label("last_used_at"))
            .select_from(tenants_table.outerjoin(receipts_table, r.tenant_id == t.tenant_id))
            .group_by(t.tenant_id, t.name, t.created_at, t.revoked, t.plan, t.contact_email)
            .order_by(asc(t.created_at))
        ).mappings().all()
    return [{**row, "revoked": bool(row["revoked"])} for row in rows]


def rotate_tenant_key(tenant_id: str) -> Optional[str]:
    """Replaces the key of an active customer. The old key stops working at
    once; the customer's receipts stay valid. Returns the new key ONCE."""
    api_key = "cyr_" + secrets.token_urlsafe(32)
    with _lock, _engine.begin() as conn:
        res = conn.execute(
            update(tenants_table)
            .where(tenants_table.c.tenant_id == tenant_id, tenants_table.c.revoked == 0)
            .values(key_hash=_hash_api_key(api_key))
        )
    return api_key if res.rowcount else None


def revoke_tenant(tenant_id: str) -> bool:
    """Disables the tenant's API key and revokes every receipt it holds."""
    with _lock, _engine.begin() as conn:
        res = conn.execute(update(tenants_table).where(tenants_table.c.tenant_id == tenant_id).values(revoked=1))
        if res.rowcount == 0:
            return False
        conn.execute(update(receipts_table).where(receipts_table.c.tenant_id == tenant_id).values(revoked=1))
    return True


def create_approver(tenant_id: str, name: str) -> Optional[dict]:
    """A person who may approve this customer's actions. The key is returned ONCE."""
    approver_id = new_id("apr")
    approver_key = "cya_" + secrets.token_urlsafe(32)
    with _lock, _engine.begin() as conn:
        active = conn.execute(
            select(tenants_table.c.tenant_id)
            .where(tenants_table.c.tenant_id == tenant_id, tenants_table.c.revoked == 0)
        ).fetchone()
        if not active:
            return None
        conn.execute(insert(approvers_table).values(
            approver_id=approver_id, tenant_id=tenant_id, name=name, key_hash=_hash_api_key(approver_key),
            created_at=datetime.now(timezone.utc).isoformat(), revoked=0,
        ))
    return {"approver_id": approver_id, "tenant_id": tenant_id, "name": name, "approver_key": approver_key}


def get_approver_by_key(approver_key: str) -> Optional[dict]:
    """The approver, unless the person or the customer has been removed."""
    with _lock, _engine.begin() as conn:
        row = conn.execute(
            select(
                approvers_table.c.approver_id, approvers_table.c.tenant_id, approvers_table.c.name,
                tenants_table.c.name.label("organisation"),
            )
            .join(tenants_table, tenants_table.c.tenant_id == approvers_table.c.tenant_id)
            .where(
                approvers_table.c.key_hash == _hash_api_key(approver_key),
                approvers_table.c.revoked == 0,
                tenants_table.c.revoked == 0,
            )
        ).mappings().fetchone()
    return dict(row) if row else None


def list_approvers(tenant_id: str) -> list:
    with _lock, _engine.begin() as conn:
        rows = conn.execute(
            select(approvers_table.c.approver_id, approvers_table.c.name,
                   approvers_table.c.created_at, approvers_table.c.revoked)
            .where(approvers_table.c.tenant_id == tenant_id)
            .order_by(asc(approvers_table.c.created_at))
        ).fetchall()
    return [{"approver_id": r[0], "name": r[1], "created_at": r[2], "revoked": bool(r[3])} for r in rows]


def revoke_approver(approver_id: str) -> bool:
    with _lock, _engine.begin() as conn:
        res = conn.execute(update(approvers_table).where(approvers_table.c.approver_id == approver_id).values(revoked=1))
    return res.rowcount > 0


def _expire_approval_requests(conn, now: str):
    conn.execute(
        update(approval_requests_table)
        .where(approval_requests_table.c.status == "pending", approval_requests_table.c.expires_at <= now)
        .values(status="expired", request=None)
    )


def create_approval_request(receipt_id: str, tenant_id: str, request_json: str, window_seconds: int) -> dict:
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(seconds=window_seconds)).isoformat()
    with _lock, _engine.begin() as conn:
        _expire_approval_requests(conn, now.isoformat())
        conn.execute(insert(approval_requests_table).values(
            receipt_id=receipt_id, tenant_id=tenant_id, request=request_json, status="pending",
            created_at=now.isoformat(), expires_at=expires_at,
        ))
    return {"status": "pending", "approval_id": receipt_id, "expires_at": expires_at}


def get_approval_request(receipt_id: str, tenant_id: str) -> Optional[dict]:
    with _lock, _engine.begin() as conn:
        _expire_approval_requests(conn, datetime.now(timezone.utc).isoformat())
        row = conn.execute(
            select(approval_requests_table)
            .where(approval_requests_table.c.receipt_id == receipt_id, approval_requests_table.c.tenant_id == tenant_id)
        ).mappings().fetchone()
    return dict(row) if row else None


def list_pending_approvals(tenant_id: str, limit: int = 100) -> list:
    with _lock, _engine.begin() as conn:
        _expire_approval_requests(conn, datetime.now(timezone.utc).isoformat())
        rows = conn.execute(
            select(approval_requests_table)
            .where(approval_requests_table.c.tenant_id == tenant_id, approval_requests_table.c.status == "pending")
            .order_by(asc(approval_requests_table.c.created_at)).limit(limit)
        ).mappings().all()
    return [dict(r) for r in rows]


def decide_approval(receipt_id: str, tenant_id: str, approver_id: str, approved: Optional[Receipt] = None) -> bool:
    """Records one decision, and the approved receipt with it, or nothing at
    all. Only a pending request can change, so two people deciding at the same
    moment cannot both succeed."""
    now = datetime.now(timezone.utc).isoformat()
    with _lock, _engine.begin() as conn:
        res = conn.execute(
            update(approval_requests_table)
            .where(
                approval_requests_table.c.receipt_id == receipt_id,
                approval_requests_table.c.tenant_id == tenant_id,
                approval_requests_table.c.status == "pending",
                approval_requests_table.c.expires_at > now,
            )
            .values(
                status="approved" if approved else "refused", request=None, decided_at=now, decided_by=approver_id,
                approved_receipt_id=approved.receipt_id if approved else None,
            )
        )
        if res.rowcount != 1:
            return False
        if approved:
            _write_receipt(conn, approved, tenant_id)
    return True


def save_evidence(pkg: EvidencePackage):
    with _lock, _engine.begin() as conn:
        conn.execute(sa_delete(evidence_table).where(evidence_table.c.evidence_id == pkg.evidence_id))
        conn.execute(insert(evidence_table).values(evidence_id=pkg.evidence_id, data=pkg.model_dump_json()))


def get_evidence(evidence_id: str) -> Optional[EvidencePackage]:
    with _lock, _engine.begin() as conn:
        row = conn.execute(
            select(evidence_table.c.data).where(evidence_table.c.evidence_id == evidence_id)
        ).fetchone()
        return EvidencePackage.model_validate_json(row[0]) if row else None


def _last_hash(conn) -> str:
    row = conn.execute(
        select(audit_log_table.c.entry_hash).order_by(desc(audit_log_table.c.seq)).limit(1)
    ).fetchone()
    return row[0] if row else "genesis"


def append_audit(event_type: str, detail: dict):
    with _lock, _engine.begin() as conn:
        prev_hash = _last_hash(conn)
        timestamp = datetime.now(timezone.utc).isoformat()
        payload = json.dumps({"timestamp": timestamp, "event_type": event_type, "detail": detail}, sort_keys=True)
        entry_hash = hashlib.sha256((prev_hash + payload).encode()).hexdigest()
        result = conn.execute(insert(audit_log_table).values(
            timestamp=timestamp, event_type=event_type, detail=json.dumps(detail),
            prev_hash=prev_hash, entry_hash=entry_hash,
        ))
        sequence = result.inserted_primary_key[0] if result.inserted_primary_key else None
    anchor_latest_hash(entry_hash, sequence)


def get_audit_log(limit: int = 200) -> list:
    with _lock, _engine.begin() as conn:
        rows = conn.execute(
            select(
                audit_log_table.c.seq, audit_log_table.c.timestamp, audit_log_table.c.event_type,
                audit_log_table.c.detail, audit_log_table.c.prev_hash, audit_log_table.c.entry_hash,
            ).order_by(asc(audit_log_table.c.seq)).limit(limit)
        ).fetchall()
        return [
            {"seq": r[0], "timestamp": r[1], "event_type": r[2], "detail": r[3], "prev_hash": r[4], "entry_hash": r[5]}
            for r in rows
        ]


def verify_audit_chain() -> bool:
    with _lock, _engine.begin() as conn:
        rows = conn.execute(
            select(
                audit_log_table.c.timestamp, audit_log_table.c.event_type,
                audit_log_table.c.detail, audit_log_table.c.prev_hash, audit_log_table.c.entry_hash,
            ).order_by(asc(audit_log_table.c.seq))
        ).fetchall()
    prev_hash = "genesis"
    for row in rows:
        payload = json.dumps(
            {"timestamp": row[0], "event_type": row[1], "detail": json.loads(row[2])},
            sort_keys=True,
        )
        expected = hashlib.sha256((prev_hash + payload).encode()).hexdigest()
        if expected != row[4] or row[3] != prev_hash:
            return False
        prev_hash = row[4]
    return True


def get_kill_switch() -> dict:
    with _lock, _engine.begin() as conn:
        row = conn.execute(
            select(kill_switch_table.c.active, kill_switch_table.c.reason)
            .where(kill_switch_table.c.id == 1)
        ).fetchone()
        return {"active": bool(row[0]), "reason": row[1]}


def set_kill_switch(active: bool, reason: Optional[str]):
    with _lock, _engine.begin() as conn:
        conn.execute(
            update(kill_switch_table).where(kill_switch_table.c.id == 1)
            .values(active=int(active), reason=reason)
        )
