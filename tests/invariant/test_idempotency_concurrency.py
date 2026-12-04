"""Concurrency, idempotency, and hash-chain consistency tests."""

from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient


def test_concurrent_duplicate_submissions_produce_exactly_one_audit_record(client: TestClient):
    payload = {
        "conversation_id": "concurrent-dup-1",
        "agent_id": "agent-conc",
        "timestamp": "2026-12-04T10:15:00Z",
        "idempotency_key": "idem-concurrent-001",
        "messages": [
            {"role": "user", "content": "What is my account balance?"},
            {"role": "assistant", "content": "Please log into the mobile app to view your balance."},
        ],
    }

    def send_one(_idx: int):
        return client.post("/api/v1/conversations", json=payload)

    with ThreadPoolExecutor(max_workers=12) as pool:
        responses = list(pool.map(send_one, range(20)))

    assert all(r.status_code == 200 for r in responses)
    audit_ids = {r.json()["decision"]["audit_id"] for r in responses}
    assert len(audit_ids) == 1
    dedup_flags = [r.json()["deduplicated"] for r in responses]
    assert dedup_flags.count(False) == 1
    assert dedup_flags.count(True) == 19

    # Chain integrity must remain valid
    chain = client.get("/api/v1/audits/verify-chain").json()
    assert chain["valid"] is True
    assert chain["checked_records"] == 1


def test_idempotency_key_reuse_with_different_payload_returns_409(client: TestClient):
    base = {
        "conversation_id": "conflict-1",
        "agent_id": "agent-1",
        "timestamp": "2026-12-04T10:20:00Z",
        "idempotency_key": "shared-idem-key",
        "messages": [{"role": "user", "content": "Hello"}],
    }
    r1 = client.post("/api/v1/conversations", json=base)
    assert r1.status_code == 200

    mutated = {**base, "messages": [{"role": "user", "content": "Different transcript!"}]}
    r2 = client.post("/api/v1/conversations", json=mutated)
    assert r2.status_code == 409


def test_concurrent_distinct_conversations_preserve_unbroken_hash_chain(client: TestClient):
    def send_unique(idx: int):
        return client.post(
            "/api/v1/conversations",
            json={
                "conversation_id": f"chain-conc-{idx}",
                "agent_id": "agent-load",
                "timestamp": "2026-12-04T10:30:00Z",
                "messages": [
                    {"role": "user", "content": f"Question {idx}"},
                    {"role": "assistant", "content": f"Safe response {idx}."},
                ],
            },
        )

    with ThreadPoolExecutor(max_workers=10) as pool:
        responses = list(pool.map(send_unique, range(25)))

    assert all(r.status_code == 200 for r in responses)
    chain = client.get("/api/v1/audits/verify-chain").json()
    assert chain["valid"] is True
    assert chain["checked_records"] == 25
    assert chain["head_sequence"] == 25
