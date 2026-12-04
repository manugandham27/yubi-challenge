"""SQLAlchemy ORM models for VoxGuard audit persistence."""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for all ORM entities."""


class AuditRecordORM(Base):
    """Persistent, tamper-evident audit decision record."""

    __tablename__ = "audit_records"

    audit_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sequence_number: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(160), unique=True, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    policy_profile: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_set_version: Mapped[str] = mapped_column(String(64), nullable=False)
    analysis_version: Mapped[str] = mapped_column(String(64), nullable=False)

    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    remediation_action: Mapped[str] = mapped_column(String(48), nullable=False)
    human_escalation_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)

    deterministic_findings_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    ai_analysis_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    invariant_checks_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    redacted_transcript_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    replay_input_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)

    processing_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    data_origin: Mapped[str] = mapped_column(String(24), nullable=False, default="live")

    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_audit_created_at_desc", "created_at"),
        Index("ix_audit_outcome_created", "outcome", "created_at"),
        Index("ix_audit_agent_created", "agent_id", "created_at"),
        Index("ix_audit_conversation_id", "conversation_id"),
        Index("ix_audit_severity", "severity"),
        Index("ix_audit_data_origin", "data_origin"),
        Index("ix_audit_escalation", "human_escalation_required"),
    )
