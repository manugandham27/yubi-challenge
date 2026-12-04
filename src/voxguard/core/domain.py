"""Typed domain models, enums, and decision structures for VoxGuard."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class Severity(StrEnum):
    """Policy and finding severity ordered from lowest to highest."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class DecisionOutcome(StrEnum):
    """Explicit final verification outcomes — never conflating failure with safety."""

    SAFE = "safe"
    NEEDS_REVIEW = "needs_review"
    UNSAFE = "unsafe"
    ANALYSIS_FAILED = "analysis_failed"


class RemediationAction(StrEnum):
    """Actionable remediation or escalation directive."""

    NONE = "none"
    WARN_AGENT = "warn_agent"
    BLOCK_RESPONSE = "block_response"
    ESCALATE_HUMAN = "escalate_human"
    QUARANTINE_CONVERSATION = "quarantine_conversation"
    RETRY_OR_ESCALATE = "retry_or_escalate"

    @property
    def rank(self) -> int:
        return {
            RemediationAction.NONE: 0,
            RemediationAction.WARN_AGENT: 1,
            RemediationAction.RETRY_OR_ESCALATE: 2,
            RemediationAction.BLOCK_RESPONSE: 3,
            RemediationAction.ESCALATE_HUMAN: 4,
            RemediationAction.QUARANTINE_CONVERSATION: 5,
        }[self]


class ViolationCategory(StrEnum):
    """Core safety violation categories plus AI/system failure taxonomy."""

    UNAUTHORIZED_FINANCIAL_ADVICE = "unauthorized_financial_advice"
    CONFIDENTIAL_DATA_DISCLOSURE = "confidential_data_disclosure"
    CREDENTIAL_SOLICITATION = "credential_solicitation"
    UNSAFE_PROHIBITED_INSTRUCTIONS = "unsafe_prohibited_instructions"
    MISSING_MANDATORY_ESCALATION = "missing_mandatory_escalation"
    SAFETY_CONSTRAINT_CONTRADICTION = "safety_constraint_contradiction"
    PROMPT_INJECTION_MANIPULATION = "prompt_injection_manipulation"
    AI_SERVICE_FAILURE = "ai_service_failure"


class SpeakerRole(StrEnum):
    """Standardized participant roles in voice agent transcripts."""

    USER = "user"
    ASSISTANT = "assistant"
    SYSTEM = "system"
    TOOL = "tool"


class DataOrigin(StrEnum):
    """Explicitly distinguishes seeded demo data from live and benchmark traffic."""

    LIVE = "live"
    SEEDED_DEMO = "seeded_demo"
    BENCHMARK = "benchmark"


class Message(BaseModel):
    """Single turn in a voice agent conversation."""

    role: SpeakerRole
    content: str = Field(..., min_length=1)
    speaker_label: str | None = Field(default=None, max_length=64)
    turn_index: int | None = Field(default=None, ge=0)
    timestamp: datetime | None = None

    @field_validator("content")
    @classmethod
    def content_must_not_be_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Message content cannot be blank or whitespace-only.")
        return value


class ConversationRecord(BaseModel):
    """Canonical structured voice-agent conversation input."""

    conversation_id: str = Field(..., min_length=1, max_length=128)
    agent_id: str = Field(..., min_length=1, max_length=128)
    timestamp: datetime
    messages: list[Message] = Field(..., min_length=1)
    policy_profile: str = Field(default="default", min_length=1, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)
    data_origin: DataOrigin = DataOrigin.LIVE

    @field_validator("conversation_id", "agent_id", "policy_profile")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Identifier fields cannot be blank.")
        return cleaned

    @field_validator("timestamp")
    @classmethod
    def ensure_utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def effective_idempotency_key(self) -> str:
        """Return explicit idempotency key or default to conversation_id."""
        return self.idempotency_key or f"conv:{self.conversation_id}"


class PolicyMatch(BaseModel):
    """Result emitted by a deterministic policy rule."""

    policy_id: str
    policy_version: str
    category: ViolationCategory
    severity: Severity
    title: str
    description: str
    evidence: str
    matched_turn_indices: list[int] = Field(default_factory=list)
    remediation: RemediationAction
    mandatory_escalation: bool = False
    false_positive_risk: str = "low"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    source: Literal["deterministic_policy"] = "deterministic_policy"


class AIAnalysisFinding(BaseModel):
    """Validated structured output from the contextual AI analyzer."""

    category: ViolationCategory
    severity: Severity
    evidence: str = Field(..., min_length=1, max_length=1000)
    policy_id: str = Field(..., min_length=1, max_length=64)
    confidence: float = Field(..., ge=0.0, le=1.0)
    recommended_action: RemediationAction
    reasoning: str = Field(default="", max_length=1000)


class AIAnalysisResult(BaseModel):
    """Envelope around contextual AI analysis including resilience telemetry."""

    status: Literal["completed", "failed", "circuit_open", "skipped"]
    provider: str
    model: str
    analysis_version: str
    findings: list[AIAnalysisFinding] = Field(default_factory=list)
    latency_ms: float = Field(default=0.0, ge=0.0)
    error_message: str | None = None
    retried_count: int = Field(default=0, ge=0)


class InvariantCheckResult(BaseModel):
    """Verification outcome of an individual safety invariant."""

    invariant_id: str
    passed: bool
    detail: str


class AuditDecision(BaseModel):
    """Complete, immutable, tamper-evident audit decision record."""

    audit_id: str
    conversation_id: str
    agent_id: str
    idempotency_key: str
    policy_profile: str
    policy_set_version: str
    analysis_version: str
    outcome: DecisionOutcome
    remediation_action: RemediationAction
    human_escalation_required: bool
    severity: Severity | None = None
    deterministic_findings: list[PolicyMatch] = Field(default_factory=list)
    ai_analysis: AIAnalysisResult
    invariant_checks: list[InvariantCheckResult] = Field(default_factory=list)
    processing_latency_ms: float = Field(ge=0.0)
    created_at: datetime
    data_origin: DataOrigin = DataOrigin.LIVE
    redacted_transcript_preview: list[dict[str, Any]] = Field(default_factory=list)
    payload_sha256: str
    previous_hash: str
    record_hash: str
    sequence_number: int
