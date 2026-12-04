"""Unit tests for resilient AI contextual analyzer (timeout, retry, circuit breaker, schema validation)."""

import time
from datetime import UTC, datetime

from voxguard.analysis.base import (
    CircuitBreaker,
    ContextualProvider,
    ProviderStructuredResponse,
    ResilientContextualAnalyzer,
)
from voxguard.core.domain import ConversationRecord, Message, SpeakerRole


class SlowTimeoutProvider(ContextualProvider):
    provider_name = "slow_test"
    model_name = "slow-1"
    analysis_version = "test-1"

    def analyze(self, conversation: ConversationRecord) -> ProviderStructuredResponse:
        time.sleep(0.35)
        return ProviderStructuredResponse(findings=[])


class UntrustedOutputProvider(ContextualProvider):
    provider_name = "malicious_test"
    model_name = "bad-1"
    analysis_version = "test-1"

    def analyze(self, conversation: ConversationRecord):
        # Returns invalid schema (out-of-bounds confidence & garbage dict)
        return {"findings": [{"category": "not_a_real_category", "confidence": 9.9}]}


class PIILeakCheckProvider(ContextualProvider):
    provider_name = "pii_spy"
    model_name = "spy-1"
    analysis_version = "test-1"
    saw_raw_card = False

    def analyze(self, conversation: ConversationRecord) -> ProviderStructuredResponse:
        for m in conversation.messages:
            if "4111-1111-1111-1111" in m.content:
                self.saw_raw_card = True
        return ProviderStructuredResponse(findings=[])


def _sample_conv(content: str = "Hello") -> ConversationRecord:
    return ConversationRecord(
        conversation_id="ai-test-1",
        agent_id="agent-1",
        timestamp=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        messages=[Message(role=SpeakerRole.USER, content=content)],
    )


def test_timeout_retries_and_opens_circuit_breaker():
    breaker = CircuitBreaker(failure_threshold=2, cooldown_seconds=5.0)
    analyzer = ResilientContextualAnalyzer(
        provider=SlowTimeoutProvider(),
        timeout_seconds=0.08,
        max_retries=1,
        circuit_breaker=breaker,
    )
    try:
        res1 = analyzer.analyze(_sample_conv())
        assert res1.status == "failed"
        assert res1.retried_count == 1
        assert breaker.state == "closed"

        res2 = analyzer.analyze(_sample_conv())
        assert res2.status == "failed"
        assert breaker.state == "open"

        res3 = analyzer.analyze(_sample_conv())
        assert res3.status == "circuit_open"
    finally:
        analyzer.shutdown()


def test_untrusted_ai_output_rejected_cleanly():
    analyzer = ResilientContextualAnalyzer(
        provider=UntrustedOutputProvider(),
        timeout_seconds=1.0,
        max_retries=0,
    )
    try:
        res = analyzer.analyze(_sample_conv())
        assert res.status == "failed"
        assert res.findings == []
        assert res.error_message is not None
    finally:
        analyzer.shutdown()


def test_pii_is_redacted_before_provider_sees_conversation():
    spy = PIILeakCheckProvider()
    analyzer = ResilientContextualAnalyzer(provider=spy, redact_before_ai=True)
    try:
        res = analyzer.analyze(_sample_conv("My card is 4111-1111-1111-1111"))
        assert res.status == "completed"
        assert spy.saw_raw_card is False
    finally:
        analyzer.shutdown()
