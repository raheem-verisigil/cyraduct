"""Who may get a signed receipt, and whose requests a limit counts."""
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from main import app
from app import config, storage
from app.rate_limit import client_address, limiter

client = TestClient(app)
KEY = "attested-key-for-tests"


@pytest.fixture(autouse=True)
def fresh_limits():
    limiter.reset()
    yield
    limiter.reset()


def ask(agent_id, key=None):
    headers = {"X-Cyraduct-Attested-Key": key} if key else {}
    return client.post("/v1/attested/evaluate", headers=headers, json={
        "agent_id": agent_id, "action_type": "read_public_doc",
        "consequence_class": "low_risk", "policy_pack": "generic", "payload": {},
    })


def test_a_stranger_cannot_get_a_receipt_for_a_real_agent(monkeypatch):
    monkeypatch.setattr(config, "ATTESTED_API_KEY", KEY)
    before = len(storage.query_receipts(agent_id="ap-agent-acme"))
    for agent in ("ap-agent-acme", "Test-agent", " test-agent", "cyraduct-public-demo-2", ""):
        assert ask(agent).status_code in (401, 422), agent
        assert ask(agent, "wrong").status_code in (401, 422), agent
    assert len(storage.query_receipts(agent_id="ap-agent-acme")) == before
    assert ask("ap-agent-acme", KEY).json()["receipt"]["agent"]["agent_id"] == "ap-agent-acme"


def test_public_demonstrations_keep_working(monkeypatch):
    monkeypatch.setattr(config, "ATTESTED_API_KEY", KEY)
    for agent in ("cyraduct-public-demo", "test-partner"):
        assert ask(agent).json()["receipt"], agent


def test_production_refuses_when_the_key_is_not_set(monkeypatch):
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    monkeypatch.setattr(config, "ATTESTED_API_KEY", "")
    assert ask("ap-agent-acme").status_code == 503
    assert ask("cyraduct-public-demo").status_code == 200


def request_from(address, **headers):
    raw = [(k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()]
    return Request({"type": "http", "headers": raw, "client": (address, 1)})


def test_limits_count_the_visitor_and_not_the_proxy(monkeypatch):
    visitor = request_from("100.64.0.3", x_real_ip="203.0.113.7")
    monkeypatch.setattr(config, "CLIENT_IP_HEADER", "x-real-ip")
    assert client_address(visitor) == "203.0.113.7"
    assert client_address(request_from("100.64.0.3")) == "100.64.0.3"
    # Where no edge sets the header, a caller must not be able to choose its own counter.
    monkeypatch.setattr(config, "CLIENT_IP_HEADER", "")
    assert client_address(visitor) == "100.64.0.3"


def test_one_visitor_does_not_use_up_anothers_limit(monkeypatch):
    monkeypatch.setattr(config, "CLIENT_IP_HEADER", "x-real-ip")

    def verify(address):
        return client.post("/v1/attested/revoke/none", headers={"x-real-ip": address}).status_code

    codes = [verify("203.0.113.7") for _ in range(31)]
    assert codes[29] == 401 and codes[30] == 429
    assert verify("203.0.113.8") == 401
