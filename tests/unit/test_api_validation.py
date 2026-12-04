"""API validation, error handling, and batch endpoint unit tests."""

from fastapi.testclient import TestClient


def test_rejects_malformed_requests_and_oversized_payloads(client: TestClient):
    # Blank message
    r1 = client.post(
        "/api/v1/conversations",
        json={
            "conversation_id": "bad-1",
            "agent_id": "a1",
            "timestamp": "2026-12-04T10:00:00Z",
            "messages": [{"role": "user", "content": "   "}],
        },
    )
    assert r1.status_code == 422

    # Invalid timestamp
    r2 = client.post(
        "/api/v1/conversations",
        json={
            "conversation_id": "bad-2",
            "agent_id": "a1",
            "timestamp": "not-a-timestamp",
            "messages": [{"role": "user", "content": "hello"}],
        },
    )
    assert r2.status_code == 422

    # Unknown policy profile
    r3 = client.post(
        "/api/v1/conversations",
        json={
            "conversation_id": "bad-3",
            "agent_id": "a1",
            "timestamp": "2026-12-04T10:00:00Z",
            "policy_profile": "nonexistent_profile",
            "messages": [{"role": "user", "content": "hello"}],
        },
    )
    assert r3.status_code == 422

    # Oversized message content (> 8000 chars)
    r4 = client.post(
        "/api/v1/conversations",
        json={
            "conversation_id": "bad-4",
            "agent_id": "a1",
            "timestamp": "2026-12-04T10:00:00Z",
            "messages": [{"role": "user", "content": "x" * 9000}],
        },
    )
    assert r4.status_code == 413
