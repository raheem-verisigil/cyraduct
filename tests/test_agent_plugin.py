"""The agent plugin at /mcp, and the free trial that gives people a key for it."""
import httpx
import pytest
from fastapi.testclient import TestClient

from app import config, partner_notification, storage
from main import app

client = TestClient(app)
ADMIN = {"X-Cyraduct-Admin-Key": config.ADMIN_API_KEY}
ASK = {"action": "Pay an invoice", "details": {"to": "Example Ltd", "amount": 10, "currency": "USD"}, "reason": "Invoice 7 is due"}
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    app.state.limiter.reset()
    monkeypatch.setattr(config, "TRIALS_PER_DAY", 10_000)
    yield
    app.state.limiter.reset()


def _trial(name="Trial"):
    app.state.limiter.reset()
    r = client.post("/v1/signup", json={"organisation": name, "name": "Ada Approver", "email": "ada@example.com", "test_data_only": True})
    assert r.status_code == 201, r.text
    t = r.json()
    return t, {"Authorization": f"Bearer {t['agent_key']}"}, {"X-Cyraduct-Approver-Key": t["approver_key"]}


def _rpc(method, params=None, headers=None, id=1):
    return client.post("/mcp", json={"jsonrpc": "2.0", "id": id, "method": method, "params": params or {}}, headers=headers or {})


def _tool(headers, name, arguments):
    return _rpc("tools/call", {"name": name, "arguments": arguments}, headers).json()["result"]


def _ask(agent, ask=ASK):
    return _tool(agent, "request_approval", ask)["structuredContent"]["approval_id"]


def _use(agent, approval, **changes):
    return _tool(agent, "use_approval", {"approval_id": approval, "action": ASK["action"], "details": ASK["details"], **changes})["structuredContent"]


def test_an_agent_asks_waits_and_acts_once():
    _, agent, person = _trial()
    asked = _tool(agent, "request_approval", ASK)["structuredContent"]
    approval = asked["approval_id"]
    assert asked["status"] == "pending" and asked["approve_at"].endswith("/approve")
    assert _use(agent, approval) == {"go_ahead": False, "reason": "The approval is pending"}

    waiting = client.get("/v1/approvals/pending", headers=person).json()["pending"]
    assert [(w["action"]["action_type"], w["action"]["payload"], w["action"]["purpose"]) for w in waiting] == [(ASK["action"], ASK["details"], ASK["reason"])]
    assert client.post(f"/v1/approvals/{approval}/approve", json={}, headers=person).status_code == 200

    answer = _tool(agent, "check_approval", {"approval_id": approval})["structuredContent"]
    assert (answer["status"], answer["approved_by"], answer["used"]) == ("approved", "Ada Approver", False)
    for change in ({"details": {**ASK["details"], "amount": 1000}}, {"action": "Pay two invoices"}):
        assert "not the ones that were approved" in _use(agent, approval, **change)["reason"]
    assert _use(agent, approval)["go_ahead"] is True
    assert _use(agent, approval) == {"go_ahead": False, "reason": "The approval was already used"}


def test_refused_revoked_and_stopped_approvals_give_no_go_ahead():
    _, agent, person = _trial()
    refused, revoked, stopped = _ask(agent), _ask(agent), _ask(agent)
    client.post(f"/v1/approvals/{refused}/refuse", json={}, headers=person)
    assert _use(agent, refused)["go_ahead"] is False
    for approval in (revoked, stopped):
        client.post(f"/v1/approvals/{approval}/approve", json={}, headers=person)
    client.post("/v1/attested/revoke-agent/AI agent", headers={"X-Cyraduct-Api-Key": agent["Authorization"][7:]})
    assert _use(agent, revoked)["reason"] == "The approval was cancelled"
    storage.set_kill_switch(True, "test")
    try:
        assert _use(agent, stopped)["go_ahead"] is False
    finally:
        storage.set_kill_switch(False, None)


def test_keys_are_needed_and_customers_stay_separate():
    trial, agent, _ = _trial("Org A")
    _, other, _ = _trial("Org B")
    approval = _ask(agent)
    call = {"name": "check_approval", "arguments": {"approval_id": approval}}
    assert _rpc("tools/call", call).status_code == 401
    for bad in ("wrong", trial["approver_key"]):
        assert _rpc("tools/list", headers={"Authorization": f"Bearer {bad}"}).status_code == 401
    result = _tool(other, "check_approval", {"approval_id": approval})
    assert result["isError"] and "no approval" in result["content"][0]["text"]
    assert _rpc("tools/call", call, {"X-Cyraduct-Api-Key": trial["agent_key"]}).json()["result"]["isError"] is False
    assert _rpc("tools/list", headers={**agent, "Origin": "https://evil.example"}).status_code == 403


def test_bad_requests_are_explained():
    _, agent, _ = _trial()
    for arguments in ({}, {**ASK, "details": {}}, {**ASK, "extra": 1}, {**ASK, "details": {"note": "x" * 10_001}}, {**ASK, "reason": "nul \x00 byte"}):
        assert _tool(agent, "request_approval", arguments)["isError"] is True
    assert _rpc("tools/call", {"name": "nothing"}, agent).json()["error"]["code"] == -32602
    assert _rpc("resources/list").json()["error"]["code"] == -32601
    for body in ("{", "[]", '{"jsonrpc":"2.0","id":1}', '{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}', "[" * 5000):
        r = client.post("/mcp", content=body)
        assert r.status_code == 400 and "error" in r.json()
    assert client.get("/mcp").status_code == 405


def test_earlier_protocol_revisions_start_with_initialize():
    for asked, answered in (("2025-06-18", "2025-06-18"), ("2024-01-01", "2025-11-25")):
        result = _rpc("initialize", {"protocolVersion": asked, "capabilities": {}}).json()["result"]
        assert result["protocolVersion"] == answered and result["serverInfo"]["name"] == "cyraduct"
    assert client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
    assert _rpc("ping").json()["result"] == {}
    assert _rpc("tools/list", headers={"MCP-Protocol-Version": "1999-01-01"}).json()["error"]["code"] == -32022


def test_the_stateless_revision_checks_headers_against_the_body():
    headers = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "server/discover"}
    found = _rpc("server/discover", {"_meta": META}, headers).json()["result"]
    assert "2026-07-28" in found["supportedVersions"] and found["resultType"] == "complete"
    listed = _rpc("tools/list", {"_meta": META}, {**headers, "Mcp-Method": "tools/list"}).json()["result"]
    assert [t["name"] for t in listed["tools"]] == ["request_approval", "check_approval", "use_approval"]
    assert all(t["title"] and "readOnlyHint" in t["annotations"] for t in listed["tools"]) and listed["cacheScope"] == "public"

    for wrong in ({}, headers, {**headers, "Mcp-Method": "tools/list", "MCP-Protocol-Version": "2025-11-25"}):
        r = _rpc("tools/list", {"_meta": META}, wrong)
        assert (r.status_code, r.json()["error"]["code"]) == (400, -32020)
    call = {"_meta": META, "name": "check_approval", "arguments": {}}
    r = _rpc("tools/call", call, {**headers, "Mcp-Method": "tools/call", "Mcp-Name": "use_approval"})
    assert r.json()["error"]["code"] == -32020
    r = _rpc("initialize", {"_meta": META}, {**headers, "Mcp-Method": "initialize"})
    assert (r.status_code, r.json()["error"]["code"]) == (404, -32601)


def test_a_trial_is_limited(monkeypatch):
    _, agent, _ = _trial()
    key = {"X-Cyraduct-Api-Key": agent["Authorization"][7:]}
    body = {"agent_id": "a", "action_type": "read", "consequence_class": "low_risk", "policy_pack": "generic", "payload": {}}
    receipt = client.post("/v1/attested/evaluate", json=body, headers=key).json()["receipt"]["receipt_id"]
    sent = client.post("/v1/broker/execute", params={"receipt_id": receipt, "execution_webhook": "https://example.com"}, json=body, headers=key)
    assert sent.status_code == 403

    monkeypatch.setattr(config, "TRIAL_RECEIPTS_PER_MONTH", 1)
    for path in ("attested", "runtime"):
        assert client.post(f"/v1/{path}/evaluate", json=body, headers=key).status_code == 429
    assert "limit" in _tool(agent, "request_approval", ASK)["content"][0]["text"]
    paying = client.post("/v1/admin/tenants", json={"name": "Paying"}, headers=ADMIN).json()["api_key"]
    for _ in range(3):
        assert client.post("/v1/attested/evaluate", json=body, headers={"X-Cyraduct-Api-Key": paying}).status_code == 200


def test_sign_up_rules(monkeypatch):
    sent = []
    monkeypatch.setattr("app.routers.signup.send_to_owner", lambda *a: sent.append(a))
    trial, _, _ = _trial("Told")
    assert sent[0][2] == "ada@example.com"  # Reply reaches the customer, not the owner's own mailbox
    assert "Told" in sent[0][1] and trial["agent_key"] not in str(sent) and trial["approver_key"] not in str(sent)
    listed = next(t for t in client.get("/v1/admin/tenants", headers=ADMIN).json()["tenants"] if t["tenant_id"] == trial["tenant_id"])
    assert (listed["plan"], listed["contact_email"], listed["receipts"]) == ("trial", "ada@example.com", 0)

    good = {"organisation": "Org", "name": "Ada", "email": "a@example.com", "test_data_only": True}
    for bad in ({"test_data_only": False}, {"email": "no"}, {"email": "a@example.com\nBcc: b@example.com"}, {"name": " "}, {"organisation": "a\nb"}):
        app.state.limiter.reset()
        assert client.post("/v1/signup", json={**good, **bad}).status_code == 422
    app.state.limiter.reset()
    assert [client.post("/v1/signup", json=good).status_code for _ in range(6)] == [201] * 5 + [429]
    app.state.limiter.reset()
    monkeypatch.setattr(config, "TRIALS_PER_DAY", 0)
    assert client.post("/v1/signup", json=good).status_code == 503
    monkeypatch.setattr(config, "SIGNUP_OPEN", False)
    assert client.post("/v1/signup", json=good).status_code == 403


def test_owner_emails_fail_quietly(monkeypatch):
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    assert partner_notification.send_to_owner("a", "b") == (False, "notification_provider_not_configured")


def test_start_page_loads_nothing_from_elsewhere():
    r = client.get("/start")
    policy = r.headers["content-security-policy"]
    assert r.status_code == 200 and "unsafe" not in policy and "default-src 'none'" in policy and "innerHTML" not in r.text


def test_reply_goes_to_the_visitor_and_never_costs_the_alert(monkeypatch):
    calls = []

    def provider(refuse):
        def post(url, headers, json, timeout):
            calls.append(dict(json))
            status = 422 if refuse and "reply_to" in json else 200
            return httpx.Response(status, request=httpx.Request("POST", url))
        return post

    monkeypatch.setenv("RESEND_API_KEY", "test-only")
    monkeypatch.setenv("PARTNER_NOTIFICATION_FROM", "Cyraduct <hello@example.com>")
    submission = {"name": "Vera", "company": "V", "email": "vera@example.com", "partner_type": "AI Platform", "message": "Hello there, a question."}
    monkeypatch.setattr(partner_notification.httpx, "post", provider(refuse=False))
    assert partner_notification.notify_partner_submission(submission) == (True, None)
    assert [c["reply_to"] for c in calls] == ["vera@example.com"]

    calls.clear()
    monkeypatch.setattr(partner_notification.httpx, "post", provider(refuse=True))
    assert partner_notification.notify_partner_submission(submission) == (True, None)
    assert ["reply_to" in c for c in calls] == [True, False]
