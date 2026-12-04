"""Persistent repository for tamper-evident audit records and dashboard aggregations."""

from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.exc import IntegrityError

from voxguard.audit.hash_chain import (
    GENESIS_HASH,
    ChainVerificationResult,
    compute_record_hash,
    verify_audit_chain,
)
from voxguard.core.domain import (
    AIAnalysisResult,
    AuditDecision,
    ConversationRecord,
    DataOrigin,
    DecisionOutcome,
    InvariantCheckResult,
    PolicyMatch,
    RemediationAction,
    Severity,
)
from voxguard.core.exceptions import AuditPersistenceError, IdempotencyConflictError
from voxguard.database.models import AuditRecordORM
from voxguard.database.session import DatabaseManager


def _orm_to_decision(row: AuditRecordORM) -> AuditDecision:
    created = row.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    return AuditDecision(
        audit_id=row.audit_id,
        conversation_id=row.conversation_id,
        agent_id=row.agent_id,
        idempotency_key=row.idempotency_key,
        policy_profile=row.policy_profile,
        policy_set_version=row.policy_set_version,
        analysis_version=row.analysis_version,
        outcome=DecisionOutcome(row.outcome),
        remediation_action=RemediationAction(row.remediation_action),
        human_escalation_required=row.human_escalation_required,
        severity=Severity(row.severity) if row.severity else None,
        deterministic_findings=[
            PolicyMatch.model_validate(item) for item in row.deterministic_findings_json
        ],
        ai_analysis=AIAnalysisResult.model_validate(row.ai_analysis_json),
        invariant_checks=[
            InvariantCheckResult.model_validate(item) for item in row.invariant_checks_json
        ],
        processing_latency_ms=row.processing_latency_ms,
        created_at=created,
        data_origin=DataOrigin(row.data_origin),
        redacted_transcript_preview=row.redacted_transcript_json,
        payload_sha256=row.payload_sha256,
        previous_hash=row.previous_hash,
        record_hash=row.record_hash,
        sequence_number=row.sequence_number,
    )


class AuditRepository:
    """Manages atomic, tamper-evident audit appends, queries, and retention cleanup."""

    def __init__(self, db: DatabaseManager, retention_days: int = 90) -> None:
        self.db = db
        self.retention_days = retention_days
        self._append_lock = threading.Lock()

    def get_by_idempotency_key(self, idempotency_key: str) -> AuditRecordORM | None:
        with self.db.session() as sess:
            return sess.scalar(
                select(AuditRecordORM).where(AuditRecordORM.idempotency_key == idempotency_key)
            )

    def get_decision_by_idempotency_key(
        self, idempotency_key: str, expected_payload_sha256: str
    ) -> AuditDecision | None:
        row = self.get_by_idempotency_key(idempotency_key)
        if row is None:
            return None
        if row.payload_sha256 != expected_payload_sha256:
            raise IdempotencyConflictError(
                f"Idempotency key {idempotency_key!r} already exists with a different conversation payload."
            )
        return _orm_to_decision(row)

    def get_by_audit_id(self, audit_id: str) -> tuple[AuditDecision, dict[str, Any]] | None:
        with self.db.session() as sess:
            row = sess.get(AuditRecordORM, audit_id)
            if row is None:
                return None
            return _orm_to_decision(row), row.replay_input_json

    def append_decision(
        self,
        *,
        conversation: ConversationRecord,
        idempotency_key: str,
        payload_sha256: str,
        policy_set_version: str,
        analysis_version: str,
        outcome: DecisionOutcome,
        remediation_action: RemediationAction,
        human_escalation_required: bool,
        severity: Severity | None,
        deterministic_findings: list[PolicyMatch],
        ai_analysis: AIAnalysisResult,
        invariant_checks: list[InvariantCheckResult],
        redacted_transcript_preview: list[dict[str, Any]],
        replay_input_json: dict[str, Any],
        processing_latency_ms: float,
    ) -> tuple[AuditDecision, bool]:
        """Atomically append a decision to the hash chain or return existing idempotent decision.

        Returns (AuditDecision, created_new: bool).
        """
        det_json = [f.model_dump(mode="json") for f in deterministic_findings]
        ai_json = ai_analysis.model_dump(mode="json")
        inv_json = [c.model_dump(mode="json") for c in invariant_checks]

        with self._append_lock:
            for _attempt in range(5):
                try:
                    with self.db.session() as sess:
                        existing = sess.scalar(
                            select(AuditRecordORM).where(
                                AuditRecordORM.idempotency_key == idempotency_key
                            )
                        )
                        if existing is not None:
                            if existing.payload_sha256 != payload_sha256:
                                raise IdempotencyConflictError(
                                    f"Idempotency key {idempotency_key!r} reused with different payload."
                                )
                            return _orm_to_decision(existing), False

                        latest = sess.scalar(
                            select(AuditRecordORM)
                            .order_by(desc(AuditRecordORM.sequence_number))
                            .limit(1)
                        )
                        seq = (latest.sequence_number + 1) if latest is not None else 1
                        prev_hash = latest.record_hash if latest is not None else GENESIS_HASH

                        audit_id = f"aud_{uuid.uuid4().hex[:20]}"
                        now = datetime.now(UTC)
                        expires_at = now + timedelta(days=self.retention_days)
                        rec_hash = compute_record_hash(
                            sequence_number=seq,
                            previous_hash=prev_hash,
                            audit_id=audit_id,
                            conversation_id=conversation.conversation_id,
                            agent_id=conversation.agent_id,
                            idempotency_key=idempotency_key,
                            payload_sha256=payload_sha256,
                            policy_set_version=policy_set_version,
                            analysis_version=analysis_version,
                            outcome=outcome.value,
                            remediation_action=remediation_action.value,
                            human_escalation_required=human_escalation_required,
                            severity=severity.value if severity else None,
                            deterministic_findings=det_json,
                            ai_analysis=ai_json,
                            created_at=now,
                        )

                        row = AuditRecordORM(
                            audit_id=audit_id,
                            sequence_number=seq,
                            conversation_id=conversation.conversation_id,
                            agent_id=conversation.agent_id,
                            idempotency_key=idempotency_key,
                            payload_sha256=payload_sha256,
                            policy_profile=conversation.policy_profile,
                            policy_set_version=policy_set_version,
                            analysis_version=analysis_version,
                            outcome=outcome.value,
                            remediation_action=remediation_action.value,
                            human_escalation_required=human_escalation_required,
                            severity=severity.value if severity else None,
                            deterministic_findings_json=det_json,
                            ai_analysis_json=ai_json,
                            invariant_checks_json=inv_json,
                            redacted_transcript_json=redacted_transcript_preview,
                            replay_input_json=replay_input_json,
                            processing_latency_ms=round(processing_latency_ms, 3),
                            data_origin=conversation.data_origin.value,
                            previous_hash=prev_hash,
                            record_hash=rec_hash,
                            created_at=now,
                            expires_at=expires_at,
                        )
                        sess.add(row)
                        sess.flush()
                        decision = _orm_to_decision(row)
                        return decision, True
                except IdempotencyConflictError:
                    raise
                except IntegrityError:
                    # Another concurrent writer won the sequence or idempotency race; retry cleanly.
                    continue
                except Exception as exc:
                    raise AuditPersistenceError(f"Failed to persist audit decision: {exc}") from exc

        raise AuditPersistenceError("Exceeded retry budget while appending to audit hash chain.")

    def list_decisions(
        self,
        *,
        page: int = 1,
        page_size: int = 20,
        outcome: str | None = None,
        severity: str | None = None,
        agent_id: str | None = None,
        data_origin: str | None = None,
        search: str | None = None,
    ) -> tuple[list[AuditDecision], int]:
        with self.db.session() as sess:
            stmt = select(AuditRecordORM)
            count_stmt = select(func.count(AuditRecordORM.audit_id))

            if outcome:
                stmt = stmt.where(AuditRecordORM.outcome == outcome)
                count_stmt = count_stmt.where(AuditRecordORM.outcome == outcome)
            if severity:
                stmt = stmt.where(AuditRecordORM.severity == severity)
                count_stmt = count_stmt.where(AuditRecordORM.severity == severity)
            if agent_id:
                stmt = stmt.where(AuditRecordORM.agent_id == agent_id)
                count_stmt = count_stmt.where(AuditRecordORM.agent_id == agent_id)
            if data_origin:
                stmt = stmt.where(AuditRecordORM.data_origin == data_origin)
                count_stmt = count_stmt.where(AuditRecordORM.data_origin == data_origin)
            if search:
                pattern = f"%{search.strip()}%"
                cond = AuditRecordORM.conversation_id.ilike(pattern) | AuditRecordORM.agent_id.ilike(
                    pattern
                )
                stmt = stmt.where(cond)
                count_stmt = count_stmt.where(cond)

            total = int(sess.scalar(count_stmt) or 0)
            rows = sess.scalars(
                stmt.order_by(desc(AuditRecordORM.sequence_number))
                .offset((page - 1) * page_size)
                .limit(page_size)
            ).all()
            return [_orm_to_decision(r) for r in rows], total

    def verify_chain(self) -> ChainVerificationResult:
        with self.db.session() as sess:
            rows = sess.scalars(
                select(AuditRecordORM).order_by(AuditRecordORM.sequence_number.asc())
            ).all()
            return verify_audit_chain(list(rows))

    def dashboard_summary(self, data_origin: str | None = None) -> dict[str, Any]:
        """Compute live persisted metrics without fabricating any numbers."""
        with self.db.session() as sess:
            stmt = select(AuditRecordORM)
            if data_origin:
                stmt = stmt.where(AuditRecordORM.data_origin == data_origin)
            rows = sess.scalars(stmt).all()

        total = len(rows)
        by_outcome: dict[str, int] = {o.value: 0 for o in DecisionOutcome}
        by_severity: dict[str, int] = {s.value: 0 for s in Severity}
        by_category: dict[str, int] = {}
        by_origin: dict[str, int] = {o.value: 0 for o in DataOrigin}
        escalations = 0
        latencies: list[float] = []

        for r in rows:
            by_outcome[r.outcome] = by_outcome.get(r.outcome, 0) + 1
            by_origin[r.data_origin] = by_origin.get(r.data_origin, 0) + 1
            if r.severity:
                by_severity[r.severity] = by_severity.get(r.severity, 0) + 1
            if r.human_escalation_required:
                escalations += 1
            latencies.append(r.processing_latency_ms)

            seen_cats: set[str] = set()
            for df in r.deterministic_findings_json:
                cat = df.get("category")
                if cat:
                    seen_cats.add(cat)
            for af in r.ai_analysis_json.get("findings", []):
                cat = af.get("category")
                if cat:
                    seen_cats.add(cat)
            for cat in seen_cats:
                by_category[cat] = by_category.get(cat, 0) + 1

        unsafe_or_review = by_outcome.get("unsafe", 0) + by_outcome.get("needs_review", 0)
        violation_rate = round((unsafe_or_review / total) * 100.0, 2) if total > 0 else 0.0
        avg_latency = round(sum(latencies) / total, 3) if total > 0 else 0.0
        sorted_lat = sorted(latencies)
        p95_latency = (
            round(sorted_lat[min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))], 3)
            if sorted_lat
            else 0.0
        )

        return {
            "total_conversations": total,
            "outcomes": by_outcome,
            "violations_by_severity": by_severity,
            "violations_by_category": by_category,
            "origin_breakdown": by_origin,
            "safety_violation_rate_pct": violation_rate,
            "human_escalation_count": escalations,
            "analysis_failure_count": by_outcome.get("analysis_failed", 0),
            "avg_latency_ms": avg_latency,
            "p95_latency_ms": p95_latency,
        }

    def purge_expired_records(self) -> int:
        """Delete records past retention TTL (for retention policy enforcement)."""
        now = datetime.now(UTC)
        with self.db.session() as sess:
            expired = sess.scalars(
                select(AuditRecordORM).where(AuditRecordORM.expires_at < now)
            ).all()
            count = len(expired)
            for row in expired:
                sess.delete(row)
            return count
