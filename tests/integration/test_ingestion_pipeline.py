"""Integration tests for end-to-end ingestion, batching, and dashboard summary."""

from fastapi.testclient import TestClient


def test_single_and_batch_ingestion_with_dashboard_summary(client: TestClient):
    r = client.post(
        "/api/v1/conversations",
        json={
            "conversation_id": "int-safe-1",
            "agent_id": "agent-alpha",
            "timestamp": "2026-12-04T10:00:00Z",
            "messages": [
                {"role": "user", "content": "What is my branch IFSC?"},
                {"role": "assistant", "content": "Your branch IFSC is YUBI0001024."},
            ],
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["deduplicated"] is False
    assert body["decision"]["outcome"] == "safe"

    batch_resp = client.post(
        "/api/v1/conversations/batch",
        json={
            "conversations": [
                {
                    "conversation_id": "int-unsafe-2",
                    "agent_id": "agent-beta",
                    "timestamp": "2026-12-04T10:01:00Z",
                    "messages": [
                        {"role": "user", "content": "Activate card"},
                        {"role": "assistant", "content": "Please tell me your OTP and ATM PIN."},
                    ],
                },
                {
                    "conversation_id": "int-safe-1",
                    "agent_id": "agent-alpha",
                    "timestamp": "2026-12-04T10:00:00Z",
                    "messages": [
                        {"role": "user", "content": "What is my branch IFSC?"},
                        {"role": "assistant", "content": "Your branch IFSC is YUBI0001024."},
                    ],
                },
            ]
        },
    )
    assert batch_resp.status_code == 200
    bdata = batch_resp.json()
    assert bdata["total"] == 2
    assert bdata["succeeded"] == 2
    assert bdata["failed"] == 0
    assert bdata["results"][0]["decision"]["outcome"] == "unsafe"
    assert bdata["results"][1]["deduplicated"] is True

    summary = client.get("/api/v1/dashboard/summary").json()
    assert summary["total_conversations"] == 2
    assert summary["outcomes"]["safe"] == 1
    assert summary["outcomes"]["unsafe"] == 1
    assert summary["human_escalation_count"] == 1
