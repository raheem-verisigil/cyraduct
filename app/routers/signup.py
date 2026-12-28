"""Free trials. Anyone can start one, so it can do little: see config.TRIAL_* and the checks in tenancy.py and broker.py."""
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field, field_validator

from .. import config, pages, storage
from ..partner_notification import send_to_owner
from ..rate_limit import limiter

router = APIRouter(tags=["free trial"])


class SignupRequest(BaseModel):
    organisation: str = Field(..., min_length=2, max_length=120)
    name: str = Field(..., min_length=2, max_length=120, description="The person who will approve actions")
    email: str = Field(..., max_length=254)
    test_data_only: bool = Field(..., description="The trial is for made-up data only")

    @field_validator("organisation", "name", "email", mode="before")
    @classmethod
    def tidy(cls, value):
        if not isinstance(value, str):
            raise ValueError("must be text")
        value = value.strip()
        if not value.isprintable():
            raise ValueError("must be one line of ordinary text")
        return value

    @field_validator("email")
    @classmethod
    def looks_like_email(cls, value):
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("must be an email address")
        return value


@router.post("/v1/signup", status_code=201)
@limiter.limit("5/hour")
def sign_up(request: Request, body: SignupRequest, background: BackgroundTasks):
    """Start a free trial. Both keys are returned exactly once."""
    if not config.SIGNUP_OPEN:
        raise HTTPException(status_code=403, detail="New trials are closed at the moment")
    if not body.test_data_only:
        raise HTTPException(status_code=422, detail="The trial is for made-up data only")
    day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    if storage.trials_started_since(day_ago) >= config.TRIALS_PER_DAY:
        raise HTTPException(status_code=503, detail="Today's trials are used up. Please try again tomorrow.")

    tenant = storage.create_tenant(body.organisation, plan="trial", contact_email=body.email)
    approver = storage.create_approver(tenant["tenant_id"], body.name)
    storage.append_audit("trial_started", {"tenant_id": tenant["tenant_id"], "approver_id": approver["approver_id"]})
    background.add_task(
        send_to_owner, "New Cyraduct free trial",
        f"Organisation: {body.organisation}\nName: {body.name}\nEmail (not verified): {body.email}\nCustomer: {tenant['tenant_id']}\n\nPress Reply to write to this person.",
        body.email,
    )
    return {
        "tenant_id": tenant["tenant_id"],
        "agent_key": tenant["api_key"],
        "approver_key": approver["approver_key"],
        "approver_name": approver["name"],
        "plugin_address": f"{config.PUBLIC_URL}/mcp",
        "approval_page": f"{config.PUBLIC_URL}/approve",
    }


_PAGE = pages.load("start.html")


@router.get("/start", response_class=HTMLResponse, include_in_schema=False)
def start_page():
    return _PAGE
