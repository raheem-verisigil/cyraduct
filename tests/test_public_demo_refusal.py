"""The website's "Test action mismatch" button: it has no key, sees a real refusal, and can never execute anything."""
import httpx
import pytest
from fastapi.testclient import TestClient

from main import app
from app import config

client = TestClient(app)
ADMIN = {"X-Cyraduct-Admin-Key": config.ADMIN_API_KEY}
ACTION = {"action_type": "read_public_doc", "consequence_class": "low_risk", "policy_pack": "generic", "payload": {}}


@pytest.fixture(autouse=True)
def _production(monkeypatch):
    app.state.limiter.reset()
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    for name in ("ATTESTED_API_KEY", "RUNTIME_API_KEY", "BROKER_API_KEY"):
        monkeypatch.setattr(config, name, "operator-only")

    def no_request(*_args, **_kwargs):
        raise AssertionError("a demonstration must never send a request")

    monkeypatch.setattr(httpx.AsyncClient, "post", no_request)
    yield
    app.state.limiter.reset()


def _issue(agent_id, headers=None):
    r = client.post("/v1/attested/evaluate", json={**ACTION, "agent_id": agent_id}, headers=headers or {})
    return r.json()["receipt"]["receipt_id"]


def _execute(receipt_id, body, headers=None, webhook="https://example.com/hook"):
    return client.post("/v1/broker/execute", params={"receipt_id": receipt_id, "execution_webhook": webhook},
                       json=body, headers=headers or {})


def test_altered_action_is_refused_exactly_as_the_website_expects():
    body = {"agent_id": "cyraduct-lab-tamper", "action_type": "deliberately_mismatched_action",
            "consequence_class": "low_risk", "payload": {}}
    r = _execute(_issue(config.PUBLIC_DEMO_AGENT), body, webhook="https://example.invalid/cyraduct-lab-sink")
    assert r.status_code == 200
    assert r.json()["reason"] == "action_binding_mismatch" and r.json()["executed"] is False


def test_matching_demo_action_is_still_never_executed():
    rid = _issue(config.PUBLIC_DEMO_AGENT)
    r = _execute(rid, {**ACTION, "agent_id": config.PUBLIC_DEMO_AGENT})
    assert r.json()["reason"] == "public_demo_never_executes" and r.json()["executed"] is False
    assert client.get(f"/v1/attested/verify/{rid}").json()["receipt"]["consumed_at"] is None


def test_every_other_receipt_still_needs_a_key():
    key = client.post("/v1/admin/tenants", json={"name": "Demo name"}, headers=ADMIN).json()["api_key"]
    owned = _issue(config.PUBLIC_DEMO_AGENT, {"X-Cyraduct-Api-Key": key})  # a customer using the demo's name
    real = _issue("bank-agent", {"X-Cyraduct-Attested-Key": "operator-only"})
    for rid in (owned, real, _issue("test-agent"), "rcpt_missing"):
        assert _execute(rid, {**ACTION, "agent_id": "bank-agent"}).status_code == 401
    demo = _issue(config.PUBLIC_DEMO_AGENT)
    assert _execute(demo, ACTION | {"agent_id": "x"}, {"X-Cyraduct-Broker-Key": "wrong"}).status_code == 401
