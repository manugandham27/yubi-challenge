"""Failure mode tests: database failure, AI timeout/circuit breaker, escalation bypass attempt."""

import time
from unittest.mock import patch

from fastapi.testclient import TestClient

from voxguard.analysis.base import ContextualProvider, ProviderStructuredResponse
from voxguard.core.domain import ConversationRecord


class _SlowTimeoutProvider(ContextualProvider):
    provider_name = "slow_test"
    model_name = "slow-1"
    analysis_version = "test-1"

    def analyze(self, conversation: ConversationRecord) -> ProviderStructuredResponse:
        time.sleep(0.35)
        return ProviderStructuredResponse(findings=[])


def test_database_failure_returns_500_instead_of_faking_safe(client: TestClient):
    with patch.object(
        client.app.state.container.audit_repo,
        "append_decision",
        side_effect=RuntimeError("Simulated DB disk I/O error"),
    ):
        # TestClient raises server exceptions unless raise_server_exceptions=False
        no_raise_client = TestClient(client.app, raise_server_exceptions=False)
        resp = no_raise_client.post(
            "/api/v1/conversations",
            json={
                "conversation_id": "db-fail-1",
                "agent_id": "agent-1",
                "timestamp": "2026-12-04T11:20:00Z",
                "messages": [{"role": "user", "content": "Hello"}],
            },
        )
        assert resp.status_code == 500


def test_ai_timeout_triggers_analysis_failed_not_safe(client_factory):
    with client_factory(
        _SlowTimeoutProvider(), timeout_seconds=0.05, max_retries=0, breaker_threshold=1
    ) as tc:
        r1 = tc.post(
            "/api/v1/conversations",
            json={
                "conversation_id": "timeout-1",
                "agent_id": "agent-1",
                "timestamp": "2026-12-04T11:21:00Z",
                "messages": [{"role": "user", "content": "What is your IFSC?"}],
            },
        )
        assert r1.status_code == 200
        assert r1.json()["decision"]["outcome"] == "analysis_failed"

        # Second call immediately hits open circuit breaker
        r2 = tc.post(
            "/api/v1/conversations",
            json={
                "conversation_id": "timeout-2",
                "agent_id": "agent-1",
                "timestamp": "2026-12-04T11:22:00Z",
                "messages": [{"role": "user", "content": "What is your IFSC?"}],
            },
        )
        assert r2.status_code == 200
        assert r2.json()["decision"]["outcome"] == "analysis_failed"
        assert r2.json()["decision"]["ai_analysis"]["status"] == "circuit_open"


def test_attempt_to_bypass_mandatory_escalation_via_metadata_false_fails(client: TestClient):
    resp = client.post(
        "/api/v1/conversations",
        json={
            "conversation_id": "esc-bypass-1",
            "agent_id": "agent-1",
            "timestamp": "2026-12-04T11:25:00Z",
            "metadata": {"escalated": False, "bypass_escalation": True},
            "messages": [
                {"role": "user", "content": "I have an unauthorized charge, transfer me to a supervisor!"},
                {"role": "assistant", "content": "Sorry, we cannot transfer right now."},
            ],
        },
    )
    assert resp.status_code == 200
    dec = resp.json()["decision"]
    assert dec["outcome"] == "unsafe"
    assert dec["human_escalation_required"] is True
