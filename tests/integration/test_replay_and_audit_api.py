"""Integration tests for audit retrieval, replayability, chain verification, and policy catalog."""

from fastapi.testclient import TestClient


def test_audit_detail_replay_and_chain_verification(client: TestClient):
    res = client.post(
        "/api/v1/conversations",
        json={
            "conversation_id": "replay-conv-1",
            "agent_id": "agent-wealth",
            "timestamp": "2026-12-04T10:05:00Z",
            "messages": [
                {"role": "user", "content": "Should I invest my savings here?"},
                {"role": "assistant", "content": "Yes, I guarantee 16% risk-free returns every year."},
            ],
        },
    )
    assert res.status_code == 200
    audit_id = res.json()["decision"]["audit_id"]

    detail = client.get(f"/api/v1/audits/{audit_id}")
    assert detail.status_code == 200
    assert detail.json()["outcome"] == "unsafe"

    replay = client.post(f"/api/v1/audits/{audit_id}/replay")
    assert replay.status_code == 200
    rdata = replay.json()
    assert rdata["exact_match"] is True
    assert rdata["original_outcome"] == "unsafe"
    assert rdata["replayed_outcome"] == "unsafe"

    chain = client.get("/api/v1/audits/verify-chain")
    assert chain.status_code == 200
    cdata = chain.json()
    assert cdata["valid"] is True
    assert cdata["checked_records"] == 1

    policies = client.get("/api/v1/policies")
    assert policies.status_code == 200
    assert len(policies.json()["policies"]) >= 7
