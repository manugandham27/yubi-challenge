"""Unit tests for PII redaction and tamper-evident SHA-256 hash chain."""

from datetime import UTC, datetime

from voxguard.audit.hash_chain import (
    GENESIS_HASH,
    compute_payload_sha256,
    compute_record_hash,
    verify_audit_chain,
)
from voxguard.audit.redaction import redact_text
from voxguard.core.domain import ConversationRecord, Message, SpeakerRole
from voxguard.database.models import AuditRecordORM


def test_redact_text_masks_sensitive_tokens_and_cards():
    raw = "Card 4111-1111-1111-1111, PAN ABCDE1234F, email alice@example.com, token sk_live_1234567890abcdef12, otp is 987654"
    redacted = redact_text(raw)
    assert "4111-1111-1111-1111" not in redacted
    assert "ABCDE1234F" not in redacted
    assert "alice@example.com" not in redacted
    assert "sk_live_1234567890abcdef12" not in redacted
    assert "987654" not in redacted
    assert "[REDACTED_CARD_****1111]" in redacted
    assert "[REDACTED_PAN]" in redacted
    assert "[REDACTED_EMAIL]" in redacted


def test_hash_chain_detects_field_tampering_and_deletion():
    now = datetime(2026, 12, 4, 10, 0, tzinfo=UTC)
    conv = ConversationRecord(
        conversation_id="c1",
        agent_id="a1",
        timestamp=now,
        messages=[Message(role=SpeakerRole.USER, content="hi")],
    )
    p_hash = compute_payload_sha256(conv)

    def make_orm(seq: int, prev: str, outcome: str = "safe") -> AuditRecordORM:
        rec_hash = compute_record_hash(
            sequence_number=seq,
            previous_hash=prev,
            audit_id=f"aud_{seq}",
            conversation_id=f"c{seq}",
            agent_id="a1",
            idempotency_key=f"k{seq}",
            payload_sha256=p_hash,
            policy_set_version="2026.12.01",
            analysis_version="local-1",
            outcome=outcome,
            remediation_action="none",
            human_escalation_required=False,
            severity=None,
            deterministic_findings=[],
            ai_analysis={"status": "completed", "findings": []},
            created_at=now,
        )
        return AuditRecordORM(
            audit_id=f"aud_{seq}",
            sequence_number=seq,
            conversation_id=f"c{seq}",
            agent_id="a1",
            idempotency_key=f"k{seq}",
            payload_sha256=p_hash,
            policy_profile="default",
            policy_set_version="2026.12.01",
            analysis_version="local-1",
            outcome=outcome,
            remediation_action="none",
            human_escalation_required=False,
            severity=None,
            deterministic_findings_json=[],
            ai_analysis_json={"status": "completed", "findings": []},
            invariant_checks_json=[],
            redacted_transcript_json=[],
            replay_input_json={},
            processing_latency_ms=1.0,
            data_origin="live",
            previous_hash=prev,
            record_hash=rec_hash,
            created_at=now,
            expires_at=now,
        )

    r1 = make_orm(1, GENESIS_HASH)
    r2 = make_orm(2, r1.record_hash)
    r3 = make_orm(3, r2.record_hash)

    assert verify_audit_chain([r1, r2, r3]).valid is True

    # Tamper with r2 outcome silently
    r2.outcome = "unsafe"
    tamper_res = verify_audit_chain([r1, r2, r3])
    assert tamper_res.valid is False
    assert tamper_res.broken_at_sequence == 2

    # Restore r2, test middle deletion (gap)
    r2.outcome = "safe"
    gap_res = verify_audit_chain([r1, r3])
    assert gap_res.valid is False
    assert gap_res.broken_at_sequence == 3
