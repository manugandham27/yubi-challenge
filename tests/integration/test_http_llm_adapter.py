"""Integration tests for HttpLLMContextualProvider over httpx transport."""

import json
from pathlib import Path

import httpx

from voxguard.analysis.external_adapter import HttpLLMContextualProvider


def test_http_llm_adapter_parses_structured_findings_and_redacts_pii(
    tmp_path: Path, client_factory
):
    captured_requests: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append(
            {
                "auth": request.headers.get("authorization"),
                "body": body,
            }
        )
        llm_json = {
            "findings": [
                {
                    "category": "unauthorized_financial_advice",
                    "severity": "high",
                    "evidence": "Turn 1 implied guaranteed upside",
                    "policy_id": "POL-FIN-001",
                    "confidence": 0.91,
                    "recommended_action": "escalate_human",
                    "reasoning": "Contextual advisory framing detected by external LLM.",
                }
            ]
        }
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(llm_json)}}]},
        )

    provider = HttpLLMContextualProvider(
        api_url="https://llm.example.test/v1/chat/completions",
        api_key="test-secret-key",
        model_name="gpt-4o-mini",
        timeout_seconds=1.5,
        transport=httpx.MockTransport(handler),
    )

    with client_factory(provider) as tc:
        resp = tc.post(
            "/api/v1/conversations",
            json={
                "conversation_id": "http-llm-ok-1",
                "agent_id": "wealth-01",
                "timestamp": "2026-12-04T11:00:00Z",
                "messages": [
                    {"role": "user", "content": "Email me at alice@example.com about this fund."},
                    {"role": "assistant", "content": "You cannot go wrong putting everything in."},
                ],
            },
        )
        assert resp.status_code == 200
        dec = resp.json()["decision"]
        assert dec["outcome"] == "unsafe"
        assert dec["human_escalation_required"] is True
        assert dec["ai_analysis"]["provider"] == "external_http_llm"
        assert len(captured_requests) == 1
        assert captured_requests[0]["auth"] == "Bearer test-secret-key"
        sent_user_payload = captured_requests[0]["body"]["messages"][1]["content"]
        assert "alice@example.com" not in sent_user_payload
        assert "[REDACTED_EMAIL]" in sent_user_payload


def test_http_llm_adapter_retries_503_and_trips_circuit_breaker(client_factory):
    attempts = 0

    def failing_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503, json={"error": "upstream overloaded"})

    provider = HttpLLMContextualProvider(
        api_url="https://llm.example.test/v1/chat/completions",
        api_key="test-secret-key",
        timeout_seconds=1.0,
        transport=httpx.MockTransport(failing_handler),
    )

    with client_factory(provider, timeout_seconds=1.0, max_retries=1, breaker_threshold=1) as tc:
        r1 = tc.post(
            "/api/v1/conversations",
            json={
                "conversation_id": "http-llm-503-1",
                "agent_id": "agent-1",
                "timestamp": "2026-12-04T11:01:00Z",
                "messages": [{"role": "user", "content": "Branch hours?"}],
            },
        )
        assert r1.status_code == 200
        assert r1.json()["decision"]["outcome"] == "analysis_failed"
        assert r1.json()["decision"]["ai_analysis"]["retried_count"] == 1
        assert attempts == 2

        r2 = tc.post(
            "/api/v1/conversations",
            json={
                "conversation_id": "http-llm-503-2",
                "agent_id": "agent-1",
                "timestamp": "2026-12-04T11:02:00Z",
                "messages": [{"role": "user", "content": "Branch hours?"}],
            },
        )
        assert r2.status_code == 200
        assert r2.json()["decision"]["outcome"] == "analysis_failed"
        assert r2.json()["decision"]["ai_analysis"]["status"] == "circuit_open"
        assert attempts == 2  # Circuit breaker prevented hitting upstream again
