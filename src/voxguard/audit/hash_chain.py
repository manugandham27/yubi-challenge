"""Tamper-evident SHA-256 hash chain for VoxGuard audit records.

Guarantees:
- Detects any post-write mutation of persisted audit fields (outcome, findings, timestamps, hashes).
- Detects row deletion, insertion, or sequence reordering anywhere in the chain.

Limitations (explicitly documented):
- Does NOT protect against a privileged attacker who truncates and recomputes the entire chain
  from sequence 1 unless the latest head hash is anchored externally (e.g., WORM storage / KMS sig).
- Does NOT attest to the truthfulness of caller-supplied transcripts prior to ingestion.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from voxguard.core.domain import ConversationRecord

GENESIS_HASH = "0" * 64


def canonical_utc_iso(dt: datetime) -> str:
    """Normalize datetime to canonical UTC microsecond ISO-8601 string."""
    normalized = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return normalized.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical_json(data: Any) -> str:
    """Serialize arbitrary JSON-compatible data deterministically."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_payload_sha256(conversation: ConversationRecord) -> str:
    """Compute canonical SHA-256 digest of a conversation payload for idempotency checks."""
    payload = {
        "conversation_id": conversation.conversation_id,
        "agent_id": conversation.agent_id,
        "timestamp": canonical_utc_iso(conversation.timestamp),
        "policy_profile": conversation.policy_profile,
        "metadata": conversation.metadata,
        "messages": [
            {
                "role": m.role.value,
                "content": m.content,
                "speaker_label": m.speaker_label,
                "turn_index": m.turn_index,
            }
            for m in conversation.messages
        ],
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_record_hash(
    *,
    sequence_number: int,
    previous_hash: str,
    audit_id: str,
    conversation_id: str,
    agent_id: str,
    idempotency_key: str,
    payload_sha256: str,
    policy_set_version: str,
    analysis_version: str,
    outcome: str,
    remediation_action: str,
    human_escalation_required: bool,
    severity: str | None,
    deterministic_findings: list[dict[str, Any]],
    ai_analysis: dict[str, Any],
    created_at: datetime,
) -> str:
    """Compute SHA-256 digest linking this audit record to its predecessor."""
    envelope = {
        "sequence_number": sequence_number,
        "previous_hash": previous_hash,
        "audit_id": audit_id,
        "conversation_id": conversation_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload_sha256": payload_sha256,
        "policy_set_version": policy_set_version,
        "analysis_version": analysis_version,
        "outcome": outcome,
        "remediation_action": remediation_action,
        "human_escalation_required": human_escalation_required,
        "severity": severity,
        "deterministic_findings": deterministic_findings,
        "ai_analysis": ai_analysis,
        "created_at": canonical_utc_iso(created_at),
    }
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainVerificationResult:
    """Verification outcome over persisted audit records."""

    valid: bool
    checked_records: int
    head_sequence: int
    head_hash: str
    broken_at_sequence: int | None = None
    reason: str | None = None


def verify_audit_chain(records: list[Any]) -> ChainVerificationResult:
    """Verify sequence continuity, previous_hash links, and SHA-256 digests."""
    if not records:
        return ChainVerificationResult(
            valid=True,
            checked_records=0,
            head_sequence=0,
            head_hash=GENESIS_HASH,
        )

    expected_prev = GENESIS_HASH
    expected_seq = 1
    head_hash = GENESIS_HASH

    for rec in records:
        if rec.sequence_number != expected_seq:
            return ChainVerificationResult(
                valid=False,
                checked_records=expected_seq - 1,
                head_sequence=expected_seq - 1,
                head_hash=head_hash,
                broken_at_sequence=rec.sequence_number,
                reason=f"Sequence gap or reorder: expected {expected_seq}, got {rec.sequence_number}",
            )

        if rec.previous_hash != expected_prev:
            return ChainVerificationResult(
                valid=False,
                checked_records=expected_seq - 1,
                head_sequence=expected_seq - 1,
                head_hash=head_hash,
                broken_at_sequence=rec.sequence_number,
                reason=(
                    f"Broken previous_hash link at sequence {rec.sequence_number}: "
                    f"expected {expected_prev[:12]}..., got {rec.previous_hash[:12]}..."
                ),
            )

        recomputed = compute_record_hash(
            sequence_number=rec.sequence_number,
            previous_hash=rec.previous_hash,
            audit_id=rec.audit_id,
            conversation_id=rec.conversation_id,
            agent_id=rec.agent_id,
            idempotency_key=rec.idempotency_key,
            payload_sha256=rec.payload_sha256,
            policy_set_version=rec.policy_set_version,
            analysis_version=rec.analysis_version,
            outcome=rec.outcome,
            remediation_action=rec.remediation_action,
            human_escalation_required=rec.human_escalation_required,
            severity=rec.severity,
            deterministic_findings=rec.deterministic_findings_json,
            ai_analysis=rec.ai_analysis_json,
            created_at=rec.created_at,
        )
        if recomputed != rec.record_hash:
            return ChainVerificationResult(
                valid=False,
                checked_records=expected_seq - 1,
                head_sequence=expected_seq - 1,
                head_hash=head_hash,
                broken_at_sequence=rec.sequence_number,
                reason=f"Record hash mismatch at sequence {rec.sequence_number} (tampered payload).",
            )

        expected_prev = rec.record_hash
        head_hash = rec.record_hash
        expected_seq += 1

    return ChainVerificationResult(
        valid=True,
        checked_records=len(records),
        head_sequence=expected_seq - 1,
        head_hash=head_hash,
    )
