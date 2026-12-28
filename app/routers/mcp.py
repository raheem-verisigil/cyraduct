"""
The agent plugin: a Model Context Protocol server at /mcp.

An AI agent connects with its customer key and gets three tools: ask a person,
look up the answer, and use an approval once. It speaks the stateless revision
2026-07-28 and the earlier revisions that start with `initialize`. No session
is kept in either case, so every request is checked by itself.
"""
import base64
import binascii
import json
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from starlette.concurrency import run_in_threadpool

from .. import __version__, config, receipts, storage
from ..canonical import canonical_json_bytes, parameters_hash
from ..models import ActionRequest
from ..rate_limit import limiter
from .attested import authorize

router = APIRouter()

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26")
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
SERVER = {"name": "cyraduct", "title": "Cyraduct Approvals", "version": __version__}
INSTRUCTIONS = (
    "Use Cyraduct before any action that a person should approve, such as a payment, a change to bank details, a "
    "deletion, or a message to a customer. Call request_approval, give the person the link, and wait. Call "
    "check_approval to see the answer. When it is approved, call use_approval with exactly the same action and "
    "details, immediately before you act. Act only if it answers go_ahead: true. Never act on a refused, expired or "
    "pending approval."
)


class _Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RequestApproval(_Arguments):
    action: str = Field(..., min_length=3, max_length=200, description="What you want to do, in a few plain words, such as 'Pay an invoice'")
    details: dict[str, Any] = Field(..., min_length=1, max_length=40, description="Every fact the person needs to decide, such as recipient, amount and account. The approval covers exactly these values.")
    reason: str = Field(..., min_length=3, max_length=1000, description="Why the action is needed")
    agent_name: str = Field("AI agent", min_length=2, max_length=100, description="Your name, shown to the person")

    @field_validator("details")
    @classmethod
    def readable(cls, value):
        # A person must be able to read all of it.
        if len(canonical_json_bytes(value)) > 10_000:
            raise ValueError("must be shorter than 10,000 characters")
        return value


class CheckApproval(_Arguments):
    approval_id: str = Field(..., max_length=64, description="The approval_id from request_approval")


class UseApproval(CheckApproval):
    action: str = Field(..., max_length=200, description="Exactly the action you asked approval for")
    details: dict[str, Any] = Field(..., description="Exactly the details you asked approval for")


def _request_approval(tenant: str, a: RequestApproval) -> dict:
    result = authorize(ActionRequest(
        agent_id=a.agent_name, framework="mcp", action_type=a.action, consequence_class="generic_tool_call",
        purpose=a.reason, payload=a.details, policy_pack="any_action_approval_v1",
    ), tenant)
    if "approval" not in result:
        raise HTTPException(status_code=409, detail="; ".join(result["decision"]["reasons"]))
    return {
        "approval_id": result["approval"]["approval_id"],
        "status": "pending",
        "approve_at": f"{config.PUBLIC_URL}/approve",
        "expires_at": result["approval"]["expires_at"],
        "next": "Ask the person to open approve_at and sign in with their approver key. Do not act yet.",
    }


def _find(tenant: str, approval_id: str) -> dict:
    row = storage.get_approval_request(approval_id, tenant)
    if not row:
        raise HTTPException(status_code=404, detail="There is no approval with this approval_id")
    return row


def _check_approval(tenant: str, a: CheckApproval) -> dict:
    row = _find(tenant, a.approval_id)
    answer = {"approval_id": a.approval_id, "status": row["status"], "expires_at": row["expires_at"]}
    receipt = storage.get_receipt(row["approved_receipt_id"]) if row["approved_receipt_id"] else None
    if receipt:
        answer |= {
            "approved_by": receipt.approval.approver_name,
            "approved_at": receipt.approval.approved_at,
            "use_before": receipt.expires_at,
            "used": receipt.consumed_at is not None,
            "receipt_id": receipt.receipt_id,
        }
    return answer


def _use_approval(tenant: str, a: UseApproval) -> dict:
    row = _find(tenant, a.approval_id)
    receipt = storage.get_receipt(row["approved_receipt_id"]) if row["approved_receipt_id"] else None
    problem = None
    if not receipt:
        problem = f"The approval is {row['status']}"
    elif storage.get_kill_switch()["active"]:
        problem = "Cyraduct is stopped at the moment"
    elif receipt.revoked:
        problem = "The approval was cancelled"
    elif not receipts.verify_signature(receipt):
        problem = "The receipt's signature is not valid"
    elif receipts.is_expired(receipt):
        problem = "The approval was not used in time. Ask again"
    elif receipt.action.type != a.action or receipt.action.parameters_hash != parameters_hash(a.details):
        problem = "The action or details are not the ones that were approved"
    # Only one caller can change a receipt from unused to used.
    elif not storage.mark_receipt_consumed(receipt.receipt_id, datetime.now(timezone.utc).isoformat()):
        problem = "The approval was already used"
    storage.append_audit("approval_use_refused" if problem else "approval_used", {
        "tenant_id": tenant, "receipt_id": a.approval_id, **({"reason": problem} if problem else {}),
    })
    if problem:
        return {"go_ahead": False, "reason": problem}
    return {"go_ahead": True, "approved_by": receipt.approval.approver_name, "receipt_id": receipt.receipt_id}


def _tool(name, title, arguments, run, description, **hints):
    schema = arguments.model_json_schema()
    schema.pop("title", None)
    schema.pop("description", None)
    for field in schema["properties"].values():
        field.pop("title", None)
    return {
        "run": run, "arguments": arguments,
        "listing": {
            "name": name, "title": title, "description": description, "inputSchema": schema,
            "annotations": {"title": title, "openWorldHint": False, **hints},
        },
    }


TOOLS = {t["listing"]["name"]: t for t in (
    _tool("request_approval", "Ask a person to approve an action", RequestApproval, _request_approval,
          "Ask a named person to approve an action before you do it. Returns an approval_id and the page where the person decides. The request waits 24 hours.",
          readOnlyHint=False, destructiveHint=False, idempotentHint=False),
    _tool("check_approval", "See whether a person has decided", CheckApproval, _check_approval,
          "Look up an approval. The status is pending, approved, refused or expired. Wait at least 10 seconds between checks.",
          readOnlyHint=True),
    _tool("use_approval", "Use an approval once", UseApproval, _use_approval,
          "Call this immediately before you act. It answers go_ahead: true only once, only within 30 minutes of the approval, and only if the action and details are exactly the approved ones.",
          readOnlyHint=False, destructiveHint=True, idempotentHint=False),
)}


class _Refused(Exception):
    def __init__(self, status: int, code: int, message: str, data: Any = None, headers: Optional[dict] = None):
        self.status, self.headers = status, headers
        self.error = {"code": code, "message": message, **({"data": data} if data else {})}


def _tenant(request: Request) -> Optional[str]:
    scheme, _, key = request.headers.get("authorization", "").partition(" ")
    key = key.strip() if scheme.lower() == "bearer" else request.headers.get("x-cyraduct-api-key")
    if not key:
        return None
    tenant = storage.get_tenant_id_by_key(key)
    if not tenant:
        raise _Refused(401, -32001, "The Cyraduct key is not valid", headers={"WWW-Authenticate": "Bearer"})
    return tenant


def _plain_header(value: Optional[str]) -> Optional[str]:
    if value and value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode()
        except (binascii.Error, UnicodeDecodeError):
            return None
    return value


def _is_modern(request: Request, method: str, params: dict) -> bool:
    """Reads the protocol revision, and refuses headers that do not match the body."""
    header = request.headers.get("mcp-protocol-version")
    version = (params.get("_meta") or {}).get(VERSION_KEY) if isinstance(params.get("_meta"), dict) else None
    asked = version or header
    if asked and asked != MODERN and asked not in LEGACY and method != "initialize":
        raise _Refused(400, -32022, "Unsupported protocol version", {"supported": [MODERN, *LEGACY], "requested": str(asked)[:40]})
    if version != MODERN and header != MODERN:
        return False
    expected = {"MCP-Protocol-Version": (header, version), "Mcp-Method": (request.headers.get("mcp-method"), method)}
    if method == "tools/call":
        expected["Mcp-Name"] = (_plain_header(request.headers.get("mcp-name")), params.get("name"))
    for name, (sent, actual) in expected.items():
        if sent is None or sent != actual:
            raise _Refused(400, -32020, f"Header mismatch: {name} is missing or does not match the body")
    return True


def _call(tenant: str, params: dict) -> dict:
    tool = TOOLS.get(params.get("name")) if isinstance(params.get("name"), str) else None
    if not tool:
        raise _Refused(200, -32602, "Unknown tool")
    try:
        answer = tool["run"](tenant, tool["arguments"].model_validate(params.get("arguments") or {}))
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'arguments'}: {e['msg']}" for e in exc.errors()[:5])
        return {"content": [{"type": "text", "text": f"Not accepted. {problems}"}], "isError": True}
    except HTTPException as exc:
        return {"content": [{"type": "text", "text": str(exc.detail)}], "isError": True}
    return {"content": [{"type": "text", "text": json.dumps(answer)}], "structuredContent": answer, "isError": False}


def _answer(request: Request, message: Any) -> Optional[dict]:
    """Returns the result, or None for a notification."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        raise _Refused(400, -32600, "Send one JSON-RPC request")
    method, params = message["method"], message.get("params") or {}
    if not isinstance(params, dict):
        raise _Refused(400, -32602, "params must be an object")
    tenant = _tenant(request)
    if "id" not in message:
        return None
    modern = _is_modern(request, method, params)
    capabilities = {"tools": {}}

    if modern and method == "server/discover":
        result = {"supportedVersions": [MODERN, *LEGACY], "capabilities": capabilities, "instructions": INSTRUCTIONS,
                  "ttlMs": 3_600_000, "cacheScope": "public"}
    elif not modern and method == "initialize":
        asked = params.get("protocolVersion")
        result = {"protocolVersion": asked if asked in LEGACY else LEGACY[0], "capabilities": capabilities,
                  "serverInfo": SERVER, "instructions": INSTRUCTIONS}
    elif not modern and method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [t["listing"] for t in TOOLS.values()]}
        if modern:
            result |= {"ttlMs": 3_600_000, "cacheScope": "public"}
    elif method == "tools/call":
        if not tenant:
            raise _Refused(401, -32001, f"A Cyraduct key is needed. Get one at {config.PUBLIC_URL}/start",
                           headers={"WWW-Authenticate": "Bearer"})
        result = _call(tenant, params)
    else:
        raise _Refused(404 if modern else 200, -32601, "Method not found")
    if modern:
        result |= {"resultType": "complete", "_meta": {"io.modelcontextprotocol/serverInfo": SERVER}}
    return result


@router.post("/mcp", include_in_schema=False)
@limiter.limit("120/minute")
async def mcp(request: Request):
    origin = request.headers.get("origin")
    if origin and origin not in {config.PUBLIC_URL, *config.ALLOWED_ORIGINS}:
        return JSONResponse({"jsonrpc": "2.0", "error": {"code": -32000, "message": "This website may not use the plugin"}}, 403)
    message = None
    try:
        try:
            message = json.loads(await request.body())
        except (ValueError, RecursionError):
            raise _Refused(400, -32700, "The body is not valid JSON")
        result = await run_in_threadpool(_answer, request, message)
    except _Refused as refused:
        body = {"jsonrpc": "2.0", "error": refused.error}
        if isinstance(message, dict) and isinstance(message.get("id"), (str, int)):
            body["id"] = message["id"]
        return JSONResponse(body, refused.status, headers=refused.headers)
    if result is None:
        return Response(status_code=202)
    return JSONResponse({"jsonrpc": "2.0", "id": message["id"], "result": result})
