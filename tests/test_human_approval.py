"""Human approval: a named person must say yes before a waiting action can be executed."""
import json
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fastapi.testclient import TestClient

from app import config, crypto, receipts, storage, url_safety
from app.models import ActionRequest, Receipt
from main import app
from verify_receipt import verify as standalone_verify

client = TestClient(app)
ADMIN = {"X-Cyraduct-Admin-Key": config.ADMIN_API_KEY}
CHANGE = {
    "agent_id": "finance-agent", "action_type": "update_vendor_bank_details",
    "consequence_class": "vendor_master_change", "policy_pack": "finance_human_approval_v1",
    "payload": {"vendor_id": "V-1", "new_account": "synthetic-0001", "callback_verified": True,
                "callback_channel_preexisting": True, "reviewer_id": "r1", "new_beneficiary": True,
                "sender_domain_match": True},
}


@pytest.fixture(autouse=True)
def _reset_limiter():
    app.state.limiter.reset()
    yield
    app.state.limiter.reset()


@pytest.fixture
def sink(monkeypatch):
    """Stands in for the bank, and records every request that reaches it."""
    calls = []

    async def post(_self, _url, json):
        calls.append(json)
        return httpx.Response(200, text="done")

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    monkeypatch.setattr(url_safety, "validate_webhook_url", lambda _url: (True, "ok"))
    return calls


def _customer(name, approver="Ada Approver"):
    t = client.post("/v1/admin/tenants", json={"name": name}, headers=ADMIN).json()
    p = client.post(f"/v1/admin/tenants/{t['tenant_id']}/approvers", json={"name": approver}, headers=ADMIN).json()
    return t, {"X-Cyraduct-Api-Key": t["api_key"]}, p, {"X-Cyraduct-Approver-Key": p["approver_key"]}


def _ask(agent, action=CHANGE):
    r = client.post("/v1/attested/evaluate", json=action, headers=agent).json()
    assert r["decision"]["decision"] == "conditional", r
    return r["approval"]["approval_id"]


def _decide(approval_id, person, what="approve", reason=None):
    return client.post(f"/v1/approvals/{approval_id}/{what}", json={"reason": reason}, headers=person)


def _execute(agent, receipt_id, action=CHANGE):
    return client.post("/v1/broker/execute", params={"receipt_id": receipt_id, "execution_webhook": "https://bank.example/x"},
                       json=action, headers=agent).json()


def test_action_runs_once_and_only_after_a_named_person_approves(sink):
    _, agent, person, person_key = _customer("Full path")
    waiting = _ask(agent)
    assert _execute(agent, waiting)["reason"] == "conditional_receipt_requires_human_approval"
    assert client.get(f"/v1/approvals/{waiting}", headers=agent).json()["status"] == "pending"

    listed = client.get("/v1/approvals/pending", headers=person_key).json()
    assert listed["approver"] == "Ada Approver"
    assert listed["organisation"] == "Full path"
    assert [i["action"]["payload"] for i in listed["pending"]] == [CHANGE["payload"]]

    assert _decide(waiting, person_key, reason="Called the supplier").status_code == 200
    answer = client.get(f"/v1/approvals/{waiting}", headers=agent).json()
    receipt = answer["receipt"]
    assert answer["status"] == "approved" and receipt["decision"] == "allow"
    assert receipt["approval"]["approver_id"] == person["approver_id"]
    assert receipt["approval"]["approver_name"] == "Ada Approver"
    assert receipt["approval"]["requested_receipt_id"] == waiting

    changed = {**CHANGE, "payload": {**CHANGE["payload"], "new_account": "synthetic-9999"}}
    assert _execute(agent, receipt["receipt_id"], changed)["reason"] == "action_binding_mismatch"
    assert sink == []
    assert _execute(agent, receipt["receipt_id"])["executed"] is True
    assert _execute(agent, receipt["receipt_id"])["reason"] == "receipt_already_consumed"
    assert len(sink) == 1


def test_the_approver_is_inside_the_signature():
    _, agent, _, person = _customer("Signature")
    receipt = _decide(_ask(agent), person).json()["receipt"]
    assert standalone_verify(receipt, crypto.public_key_b64())[0] is True
    for change in ({"approver_name": "Someone Else"}, {"approver_id": "apr_other"}):
        forged = {**receipt, "approval": {**receipt["approval"], **change}}
        assert standalone_verify(forged, crypto.public_key_b64())[0] is False
    without = {k: v for k, v in receipt.items() if k != "approval"}
    assert standalone_verify(without, crypto.public_key_b64())[0] is False


def test_receipts_without_an_approval_keep_their_old_form():
    req = ActionRequest(agent_id="a", action_type="read", consequence_class="low_risk")
    receipt = receipts.issue_receipt(req, "act_1", "allow", "generic", "1", [], [])
    data = receipt.model_dump()
    assert "approval" not in data and "approval" not in json.loads(receipt.model_dump_json())
    assert receipts.verify_signature(Receipt.model_validate(data))
    assert standalone_verify(data, crypto.public_key_b64())[0] is True


def test_the_agent_cannot_approve_or_appoint_an_approver():
    tenant, agent, person, person_key = _customer("Agent")
    waiting = _ask(agent)
    as_approver = {"X-Cyraduct-Approver-Key": tenant["api_key"]}
    for headers in ({}, agent, as_approver):
        assert _decide(waiting, headers).status_code == 401
        assert client.get("/v1/approvals/pending", headers=headers).status_code == 401
        assert client.post(f"/v1/admin/tenants/{tenant['tenant_id']}/approvers", json={"name": "Robot"}, headers=headers).status_code == 401
    # The other way round, the approver's key cannot act as the agent.
    assert client.post("/v1/attested/evaluate", json=CHANGE,
                       headers={"X-Cyraduct-Api-Key": person["approver_key"]}).status_code == 401
    listing = client.get(f"/v1/admin/tenants/{tenant['tenant_id']}/approvers", headers=ADMIN)
    assert person["approver_id"] in listing.text and person["approver_key"] not in listing.text


def test_another_customers_approver_sees_and_decides_nothing():
    _, agent_a, _, person_a = _customer("A")
    _, agent_b, _, person_b = _customer("B")
    waiting = _ask(agent_a)
    assert client.get("/v1/approvals/pending", headers=person_b).json()["pending"] == []
    for what in ("approve", "refuse"):
        assert _decide(waiting, person_b, what).status_code == 404
    assert client.get(f"/v1/approvals/{waiting}", headers=agent_b).status_code == 404
    assert client.get(f"/v1/approvals/{waiting}").status_code == 401
    assert _decide(waiting, person_a).status_code == 200


def test_a_refusal_is_final(sink):
    _, agent, _, person = _customer("Refusal")
    waiting = _ask(agent)
    assert _decide(waiting, person, "refuse", "Supplier did not confirm").status_code == 200
    assert _decide(waiting, person).status_code == 409
    answer = client.get(f"/v1/approvals/{waiting}", headers=agent).json()
    assert answer["status"] == "refused" and answer["receipt"] is None
    assert _execute(agent, waiting)["executed"] is False and sink == []


def test_only_one_of_two_simultaneous_decisions_counts():
    _, agent, _, person = _customer("Race")
    waiting = _ask(agent)
    with ThreadPoolExecutor(2) as pool:
        codes = sorted(r.status_code for r in pool.map(lambda w: _decide(waiting, person, w), ("approve", "refuse")))
    assert codes == [200, 409]


def test_removed_people_and_customers_cannot_approve():
    tenant, agent, person, key = _customer("Removal")
    waiting = _ask(agent)
    assert client.post(f"/v1/admin/approvers/{person['approver_id']}/revoke", headers=ADMIN).status_code == 200
    assert _decide(waiting, key).status_code == 401

    tenant, agent, _, key = _customer("Removal 2")
    waiting = _ask(agent)
    client.post(f"/v1/admin/tenants/{tenant['tenant_id']}/revoke", headers=ADMIN)
    assert _decide(waiting, key).status_code == 401
    assert client.post(f"/v1/admin/tenants/{tenant['tenant_id']}/approvers", json={"name": "New"}, headers=ADMIN).status_code == 404


def test_revoked_or_expired_requests_and_the_kill_switch_stop_an_approval(monkeypatch):
    _, agent, _, person = _customer("Stops")
    revoked = _ask(agent)
    client.post(f"/v1/attested/revoke/{revoked}", headers=agent)
    assert _decide(revoked, person).status_code == 409

    monkeypatch.setattr(config, "APPROVAL_WINDOW_SECONDS", -1)
    expired = _ask(agent)
    assert _decide(expired, person).status_code == 409
    assert client.get(f"/v1/approvals/{expired}", headers=agent).json()["status"] == "expired"
    monkeypatch.undo()

    waiting = _ask(agent)
    storage.set_kill_switch(True, "test")
    try:
        assert _decide(waiting, person).status_code == 503
    finally:
        storage.set_kill_switch(False, None)
    assert _decide(waiting, person).status_code == 200


def test_the_action_is_deleted_once_it_is_decided_or_expired(monkeypatch):
    tenant, agent, _, person = _customer("Deletion")
    approved, refused = _ask(agent), _ask(agent)
    _decide(approved, person)
    _decide(refused, person, "refuse")
    monkeypatch.setattr(config, "APPROVAL_WINDOW_SECONDS", -1)
    expired = _ask(agent)
    for waiting in (approved, refused, expired):
        assert storage.get_approval_request(waiting, tenant["tenant_id"])["request"] is None
    log = client.get("/v1/admin/audit-log", params={"limit": 100000}, headers=ADMIN).json()
    assert log["chain_valid"] is True and "synthetic-0001" not in json.dumps(log)


def test_a_claimed_second_approval_is_not_enough_under_the_new_policy():
    _, agent, _, _ = _customer("Claim")
    _ask(agent, {**CHANGE, "payload": {**CHANGE["payload"], "dual_approval": True}})
    missing = {**CHANGE, "payload": {**CHANGE["payload"], "callback_verified": False}}
    r = client.post("/v1/attested/evaluate", json=missing, headers=agent).json()
    assert r["decision"]["decision"] == "deny" and r["receipt"] is None and "approval" not in r


def test_page_loads_nothing_from_elsewhere_and_cannot_be_framed():
    r = client.get("/approve")
    policy = r.headers["content-security-policy"]
    assert r.status_code == 200 and "frame-ancestors 'none'" in policy and "unsafe" not in policy
    assert "innerHTML" not in r.text and "http" not in r.text
