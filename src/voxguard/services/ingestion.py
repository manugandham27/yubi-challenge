"""End-to-end conversation ingestion, verification, persistence, and replay service."""

from __future__ import annotations

import time
from dataclasses import dataclass

from voxguard.analysis.base import ResilientContextualAnalyzer
from voxguard.audit.hash_chain import compute_payload_sha256
from voxguard.audit.redaction import build_transcript_preview, redact_conversation
from voxguard.audit.repository import AuditRepository
from voxguard.core.config import Settings
from voxguard.core.domain import AuditDecision, ConversationRecord
from voxguard.core.exceptions import InputValidationError, PayloadTooLargeError
from voxguard.monitoring.logging import get_logger
from voxguard.monitoring.metrics import MetricsCollector
from voxguard.policies.engine import PolicyEngine
from voxguard.services.decision_engine import DecisionEngine

logger = get_logger("voxguard.ingestion")


@dataclass(frozen=True)
class AuditSubmissionResponse:
    """Result of auditing a single conversation."""

    decision: AuditDecision
    deduplicated: bool


@dataclass(frozen=True)
class ReplayResult:
    """Result of replaying a stored audit decision."""

    audit_id: str
    original_outcome: str
    replayed_outcome: str
    original_remediation: str
    replayed_remediation: str
    exact_match: bool
    original_policy_set_version: str
    current_policy_set_version: str
    original_analysis_version: str
    current_analysis_version: str
    redaction_note: str
    replayed_deterministic_count: int
    replayed_ai_findings_count: int


class IngestionService:
    """Orchestrates validation, deterministic policy checks, AI analysis, invariants, and audit."""

    def __init__(
        self,
        *,
        settings: Settings,
        policy_engine: PolicyEngine,
        ai_analyzer: ResilientContextualAnalyzer,
        decision_engine: DecisionEngine,
        audit_repo: AuditRepository,
        metrics: MetricsCollector,
    ) -> None:
        self.settings = settings
        self.policy_engine = policy_engine
        self.ai_analyzer = ai_analyzer
        self.decision_engine = decision_engine
        self.audit_repo = audit_repo
        self.metrics = metrics

    def _validate_limits(self, conversation: ConversationRecord) -> None:
        if len(conversation.messages) > self.settings.max_messages_per_conversation:
            raise PayloadTooLargeError(
                f"Conversation exceeds max messages ({self.settings.max_messages_per_conversation})."
            )
        for idx, msg in enumerate(conversation.messages):
            if len(msg.content) > self.settings.max_message_chars:
                raise PayloadTooLargeError(
                    f"Message at index {idx} exceeds max length ({self.settings.max_message_chars} chars)."
                )
        # Validate profile exists early
        try:
            self.policy_engine.catalog.get_policies_for_profile(conversation.policy_profile)
        except Exception as exc:
            raise InputValidationError(str(exc)) from exc

    def ingest_conversation(self, conversation: ConversationRecord) -> AuditSubmissionResponse:
        """Audit a single conversation idempotently and persist a tamper-evident record."""
        start = time.perf_counter()
        self._validate_limits(conversation)

        idempotency_key = conversation.effective_idempotency_key()
        payload_sha256 = compute_payload_sha256(conversation)

        # Fast-path idempotency check prior to running analyzers
        existing = self.audit_repo.get_decision_by_idempotency_key(
            idempotency_key, payload_sha256
        )
        if existing is not None:
            latency_ms = (time.perf_counter() - start) * 1000.0
            self.metrics.record_audit(
                outcome=existing.outcome.value,
                latency_ms=latency_ms,
                human_escalation=existing.human_escalation_required,
                ai_failed=existing.ai_analysis.status in {"failed", "circuit_open"},
                deduplicated=True,
            )
            return AuditSubmissionResponse(decision=existing, deduplicated=True)

        # 1. Deterministic policy evaluation on validated transcript
        deterministic_findings = self.policy_engine.evaluate(conversation)

        # 2. Contextual AI evaluation (redacted before external call inside analyzer)
        ai_result = self.ai_analyzer.analyze(conversation)

        # 3. Monotonic decision synthesis + strict invariant enforcement
        combined = self.decision_engine.combine(deterministic_findings, ai_result)

        # 4. Prepare redacted storage artifacts
        stored_conv = (
            redact_conversation(conversation)
            if self.settings.redact_before_storage
            else conversation
        )
        preview = build_transcript_preview(stored_conv, redact=False)
        replay_input_json = stored_conv.model_dump(mode="json")

        total_ms = (time.perf_counter() - start) * 1000.0

        # 5. Atomic append to tamper-evident hash chain (handles concurrent idempotency races)
        persisted, created_new = self.audit_repo.append_decision(
            conversation=conversation,
            idempotency_key=idempotency_key,
            payload_sha256=payload_sha256,
            policy_set_version=self.policy_engine.policy_set_version,
            analysis_version=ai_result.analysis_version,
            outcome=combined.outcome,
            remediation_action=combined.remediation_action,
            human_escalation_required=combined.human_escalation_required,
            severity=combined.severity,
            deterministic_findings=deterministic_findings,
            ai_analysis=ai_result,
            invariant_checks=combined.invariant_checks,
            redacted_transcript_preview=preview,
            replay_input_json=replay_input_json,
            processing_latency_ms=total_ms,
        )

        self.metrics.record_audit(
            outcome=persisted.outcome.value,
            latency_ms=total_ms,
            human_escalation=persisted.human_escalation_required,
            ai_failed=persisted.ai_analysis.status in {"failed", "circuit_open"},
            deduplicated=not created_new,
        )
        logger.info(
            "conversation_audited",
            audit_id=persisted.audit_id,
            conversation_id=persisted.conversation_id,
            outcome=persisted.outcome.value,
            severity=persisted.severity.value if persisted.severity else None,
            escalation=persisted.human_escalation_required,
            deduplicated=not created_new,
            latency_ms=round(total_ms, 3),
        )
        return AuditSubmissionResponse(decision=persisted, deduplicated=not created_new)

    def replay_audit(self, audit_id: str) -> ReplayResult | None:
        """Re-evaluate a persisted conversation snapshot and compare with recorded decision."""
        found = self.audit_repo.get_by_audit_id(audit_id)
        if found is None:
            return None
        original, replay_input_json = found
        replay_conv = ConversationRecord.model_validate(replay_input_json)

        det_findings = self.policy_engine.evaluate(replay_conv)
        ai_result = self.ai_analyzer.analyze(replay_conv)
        combined = self.decision_engine.combine(det_findings, ai_result)

        redaction_note = (
            "Replay executed against stored redacted snapshot (raw PII masked prior to persistence)."
            if self.settings.redact_before_storage
            else "Replay executed against unredacted stored snapshot."
        )
        exact_match = (
            original.outcome == combined.outcome
            and original.remediation_action == combined.remediation_action
        )

        return ReplayResult(
            audit_id=audit_id,
            original_outcome=original.outcome.value,
            replayed_outcome=combined.outcome.value,
            original_remediation=original.remediation_action.value,
            replayed_remediation=combined.remediation_action.value,
            exact_match=exact_match,
            original_policy_set_version=original.policy_set_version,
            current_policy_set_version=self.policy_engine.policy_set_version,
            original_analysis_version=original.analysis_version,
            current_analysis_version=ai_result.analysis_version,
            redaction_note=redaction_note,
            replayed_deterministic_count=len(det_findings),
            replayed_ai_findings_count=len(ai_result.findings),
        )
