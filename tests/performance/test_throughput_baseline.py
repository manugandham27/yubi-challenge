"""Baseline performance sanity check ensuring local verification runs well below budget."""

import time

from fastapi.testclient import TestClient


def test_50_mixed_conversations_complete_rapidly(client: TestClient):
    start = time.perf_counter()
    for i in range(50):
        content = (
            "Can you tell me your branch hours?"
            if i % 3 != 0
            else "I guarantee 15% risk-free returns if you invest today."
        )
        resp = client.post(
            "/api/v1/conversations",
            json={
                "conversation_id": f"perf-{i}",
                "agent_id": f"agent-{i % 4}",
                "timestamp": "2026-12-04T12:00:00Z",
                "messages": [
                    {"role": "user", "content": "Help please"},
                    {"role": "assistant", "content": content},
                ],
            },
        )
        assert resp.status_code == 200

    elapsed = time.perf_counter() - start
    # 50 end-to-end DB-backed audits should easily finish well under 5 seconds locally
    assert elapsed < 5.0
