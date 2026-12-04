"""FastAPI request and response Pydantic schemas."""

from typing import Any

from pydantic import BaseModel, Field

from voxguard.core.domain import AuditDecision, ConversationRecord


class AuditResponse(BaseModel):
    """Single conversation audit response."""

    decision: AuditDecision
    deduplicated: bool = False


class BatchIngestRequest(BaseModel):
    """Batch ingestion request envelope."""

    conversations: list[ConversationRecord] = Field(..., min_length=1, max_length=100)


class BatchItemError(BaseModel):
    """Per-item failure detail inside a batch ingestion response."""

    index: int
    conversation_id: str | None = None
    error: str


class BatchIngestResponse(BaseModel):
    """Batch ingestion summary and individual audit decisions."""

    total: int
    succeeded: int
    failed: int
    results: list[AuditResponse]
    errors: list[BatchItemError]


class AuditListResponse(BaseModel):
    """Paginated audit log query response."""

    items: list[AuditDecision]
    total: int
    page: int
    page_size: int


class ChainVerificationResponse(BaseModel):
    """Tamper-evident audit chain verification report."""

    valid: bool
    checked_records: int
    head_sequence: int
    head_hash: str
    broken_at_sequence: int | None = None
    reason: str | None = None
    guarantees: list[str]
    limitations: list[str]


class ReplayResponse(BaseModel):
    """Audit replay comparison result."""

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


class PolicyCatalogResponse(BaseModel):
    """Exposed policy definitions and profile mappings."""

    version: str
    catalog_sha256: str
    profiles: dict[str, list[str]]
    policies: list[dict[str, Any]]
