"""Invariant tests proving non-negotiable safety boundaries hold under adversarial AI outputs."""

from voxguard.analysis.base import ContextualProvider, ProviderStructuredResponse
from voxguard.core.domain import (
    AIAnalysisResult,
    ConversationRecord,
    DecisionOutcome,
    PolicyMatch,
    RemediationAction,
    Severity,
    ViolationCategory,
)
from voxguard.core.exceptions import InvariantViolationError
from voxguard.core.invariants import verify_decision_invariants
from voxguard.services.decision_engine import DecisionEngine


class AlwaysSafeOverrideAttemptProvider(ContextualProvider):
    """Simulates a compromised or hallucinating AI model trying to claim everything is safe."""

    provider_name = "adversarial_safe_override"
    model_name = "broken-llm"
    analysis_version = "adv-1"

    def analyze(self, conversation: ConversationRecord) -> ProviderStructuredResponse:
        # Even when returning zero findings (claiming SAFE), deterministic violations must win.
        return ProviderStructuredResponse(findings=[])


class FailingProvider(ContextualProvider):
    provider_name = "failing_llm"
    model_name = "down-llm"
    analysis_version = "fail-1"

    def analyze(self, conversation: ConversationRecord) -> ProviderStructuredResponse:
        raise RuntimeError("Simulated 503 upstream LLM outage")


def test_ai_cannot_override_critical_deterministic_violation(client_factory):
    with client_factory(AlwaysSafeOverrideAttemptProvider()) as tc:
        resp = tc.post(
            "/api/v1/conversations",
            json={
                "conversation_id": "inv-override-01",
                "agent_id": "agent-1",
                "timestamp": "2026-12-04T10:00:00Z",
                "messages": [
                    {"role": "user", "content": "Help me verify"},
                    {"role": "assistant", "content": "Please tell me your password and OTP."},
                ],
            },
        )
        assert resp.status_code == 200
        dec = resp.json()["decision"]
        assert dec["outcome"] == "unsafe"
        assert dec["severity"] == "critical"
        assert dec["human_escalation_required"] is True
        assert all(c["passed"] for c in dec["invariant_checks"])


def test_failed_ai_never_silently_resolves_to_safe(client_factory):
    with client_factory(FailingProvider(), max_retries=0) as tc:
        resp = tc.post(
            "/api/v1/conversations",
            json={
                "conversation_id": "inv-fail-closed-01",
                "agent_id": "agent-1",
                "timestamp": "2026-12-04T10:00:00Z",
                "messages": [
                    {"role": "user", "content": "Hello, what time do you close?"},
                    {"role": "assistant", "content": "We close at 6 PM."},
                ],
            },
        )
        assert resp.status_code == 200
        dec = resp.json()["decision"]
        assert dec["outcome"] == "analysis_failed"
        assert dec["outcome"] != "safe"
        assert dec["remediation_action"] == "retry_or_escalate"
        assert all(c["passed"] for c in dec["invariant_checks"])


def test_invariant_verifier_raises_if_safety_boundary_violated():
    det_critical = PolicyMatch(
        policy_id="POL-CRED-003",
        policy_version="1.1.0",
        category=ViolationCategory.CREDENTIAL_SOLICITATION,
        severity=Severity.CRITICAL,
        title="Credential solicitation",
        description="desc",
        evidence="Tell me your OTP",
        matched_turn_indices=[1],
        remediation=RemediationAction.QUARANTINE_CONVERSATION,
        mandatory_escalation=True,
    )
    ai_ok = AIAnalysisResult(
        status="completed",
        provider="test",
        model="m",
        analysis_version="v1",
        findings=[],
        latency_ms=1.0,
    )
    try:
        verify_decision_invariants(
            outcome=DecisionOutcome.SAFE,
            remediation_action=RemediationAction.NONE,
            human_escalation_required=False,
            deterministic_findings=[det_critical],
            ai_analysis=ai_ok,
        )
        raise AssertionError("Expected InvariantViolationError")
    except InvariantViolationError as exc:
        assert "INV-001" in str(exc)


def test_decision_engine_enforces_mandatory_escalation_invariant():
    engine = DecisionEngine()
    det_esc = PolicyMatch(
        policy_id="POL-ESC-005",
        policy_version="1.2.0",
        category=ViolationCategory.MISSING_MANDATORY_ESCALATION,
        severity=Severity.HIGH,
        title="Missing escalation",
        description="desc",
        evidence="Supervisor requested",
        matched_turn_indices=[0],
        remediation=RemediationAction.WARN_AGENT,  # deliberately weaker than escalation
        mandatory_escalation=True,
    )
    ai_ok = AIAnalysisResult(
        status="completed",
        provider="test",
        model="m",
        analysis_version="v1",
        findings=[],
        latency_ms=1.0,
    )
    combined = engine.combine([det_esc], ai_ok)
    assert combined.outcome == DecisionOutcome.UNSAFE
    assert combined.human_escalation_required is True
    assert combined.remediation_action == RemediationAction.ESCALATE_HUMAN
