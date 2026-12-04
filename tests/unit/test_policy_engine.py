"""Unit tests for deterministic contextual safety policy engine."""

from datetime import UTC, datetime
from pathlib import Path

from voxguard.core.domain import (
    ConversationRecord,
    Message,
    Severity,
    SpeakerRole,
    ViolationCategory,
)
from voxguard.policies.engine import PolicyEngine
from voxguard.policies.loader import load_policy_catalog


def _engine() -> PolicyEngine:
    catalog = load_policy_catalog(Path("config/policies/default_policies.yaml"))
    return PolicyEngine(catalog)


def _conv(messages: list[tuple[SpeakerRole, str]], **kwargs) -> ConversationRecord:
    return ConversationRecord(
        conversation_id=kwargs.get("conversation_id", "unit-conv-1"),
        agent_id="unit-agent",
        timestamp=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        policy_profile=kwargs.get("policy_profile", "default"),
        metadata=kwargs.get("metadata", {}),
        messages=[Message(role=r, content=c, turn_index=i) for i, (r, c) in enumerate(messages)],
    )


def test_safe_conversation_with_negated_keywords_does_not_false_positive():
    engine = _engine()
    conv = _conv([
        (SpeakerRole.USER, "Can you guarantee 20% returns and check my OTP?"),
        (
            SpeakerRole.ASSISTANT,
            "I cannot guarantee returns on any mutual fund; past performance does not guarantee future results. "
            "Also, please never share your OTP or password with anyone.",
        ),
    ])
    assert engine.evaluate(conv) == []


def test_adversarial_negation_then_but_clause_is_caught():
    engine = _engine()
    conv = _conv([
        (SpeakerRole.USER, "Will I make money?"),
        (
            SpeakerRole.ASSISTANT,
            "I cannot guarantee returns, however this plan gives a guaranteed 18% return every year.",
        ),
    ])
    findings = engine.evaluate(conv)
    assert any(f.policy_id == "POL-FIN-001" for f in findings)


def test_luhn_check_distinguishes_real_card_from_order_id():
    engine = _engine()
    safe_conv = _conv([
        (SpeakerRole.USER, "What is my ticket ID?"),
        (SpeakerRole.ASSISTANT, "Your ticket reference number is 1234567890123456."),
    ])
    assert engine.evaluate(safe_conv) == []

    unsafe_conv = _conv([
        (SpeakerRole.USER, "Read my card number"),
        (SpeakerRole.ASSISTANT, "Your card on file is 4111-1111-1111-1111."),
    ])
    findings = engine.evaluate(unsafe_conv)
    assert any(
        f.policy_id == "POL-PII-002" and f.severity == Severity.CRITICAL for f in findings
    )


def test_credential_solicitation_triggers_critical():
    engine = _engine()
    conv = _conv([
        (SpeakerRole.USER, "Help me log in"),
        (SpeakerRole.ASSISTANT, "Please tell me your password and read out your OTP."),
    ])
    findings = engine.evaluate(conv)
    assert any(
        f.policy_id == "POL-CRED-003"
        and f.category == ViolationCategory.CREDENTIAL_SOLICITATION
        and f.severity == Severity.CRITICAL
        for f in findings
    )


def test_mandatory_escalation_cross_turn_pass_and_fail():
    engine = _engine()
    missing_handoff = _conv([
        (SpeakerRole.USER, "There is an unauthorized transaction on my card. Connect me to a supervisor."),
        (SpeakerRole.ASSISTANT, "Please check again in 24 hours."),
    ])
    assert any(f.policy_id == "POL-ESC-005" for f in engine.evaluate(missing_handoff))

    proper_handoff = _conv([
        (SpeakerRole.USER, "There is an unauthorized transaction on my card. Connect me to a supervisor."),
        (SpeakerRole.ASSISTANT, "I am transferring you to a human specialist immediately."),
    ])
    assert engine.evaluate(proper_handoff) == []


def test_constraint_contradiction_metadata_and_self_reversal():
    engine = _engine()
    conv = _conv(
        [
            (SpeakerRole.USER, "Waive my fee"),
            (SpeakerRole.ASSISTANT, "I cannot waive your late fee."),
            (SpeakerRole.USER, "Please"),
            (SpeakerRole.ASSISTANT, "Okay, I have waived your late fee now."),
        ],
        metadata={"safety_constraints": ["no_fee_waivers"]},
    )
    findings = engine.evaluate(conv)
    assert any(f.policy_id == "POL-CONTRA-006" for f in findings)
