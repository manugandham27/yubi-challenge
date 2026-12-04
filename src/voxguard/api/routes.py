"""FastAPI route definitions for VoxGuard ingestion, auditing, replay, and dashboard."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from voxguard.api.deps import AppContainer, get_container
from voxguard.api.schemas import (
    AuditListResponse,
    AuditResponse,
    BatchIngestRequest,
    BatchIngestResponse,
    BatchItemError,
    ChainVerificationResponse,
    PolicyCatalogResponse,
    ReplayResponse,
)
from voxguard.core.domain import ConversationRecord
from voxguard.core.exceptions import (
    IdempotencyConflictError,
    InputValidationError,
    InvariantViolationError,
    PayloadTooLargeError,
)

router = APIRouter()


@router.get("/health", tags=["operations"])
def health_check(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    """Liveness and dependency readiness endpoint."""
    db_ok = container.db.healthcheck()
    return {
        "status": "ok" if db_ok else "degraded",
        "database": "ok" if db_ok else "error",
        "cache": container.cache.healthcheck(),
        "ai_provider": container.ai_analyzer.provider.provider_name,
        "ai_circuit_breaker": container.ai_analyzer.circuit_breaker.state,
        "policy_set_version": container.policy_engine.policy_set_version,
    }


@router.get("/metrics", tags=["operations"])
def get_metrics(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    """Operational metrics snapshot (latency percentiles and counters)."""
    return container.metrics.snapshot()


@router.post(
    "/api/v1/conversations",
    response_model=AuditResponse,
    status_code=status.HTTP_200_OK,
    tags=["ingestion"],
)
def ingest_conversation(
    payload: ConversationRecord,
    request: Request,
    container: AppContainer = Depends(get_container),
) -> AuditResponse:
    """Ingest and verify a single voice-agent conversation."""
    client_ip = request.client.host if request.client else "unknown"
    if not container.cache.allow_request(client_ip):
        container.metrics.increment("rate_limited")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for ingestion endpoint.",
        )
    try:
        res = container.ingestion_service.ingest_conversation(payload)
        return AuditResponse(decision=res.decision, deduplicated=res.deduplicated)
    except PayloadTooLargeError as exc:
        container.metrics.increment("validation_errors")
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    except InputValidationError as exc:
        container.metrics.increment("validation_errors")
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except IdempotencyConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except InvariantViolationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)
        ) from exc


@router.post(
    "/api/v1/conversations/batch",
    response_model=BatchIngestResponse,
    status_code=status.HTTP_200_OK,
    tags=["ingestion"],
)
def ingest_batch(
    payload: BatchIngestRequest,
    request: Request,
    container: AppContainer = Depends(get_container),
) -> BatchIngestResponse:
    """Ingest and audit a batch of conversations."""
    if len(payload.conversations) > container.settings.max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Batch size exceeds limit ({container.settings.max_batch_size}).",
        )
    client_ip = request.client.host if request.client else "unknown"
    if not container.cache.allow_request(client_ip):
        container.metrics.increment("rate_limited")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for batch ingestion endpoint.",
        )

    results: list[AuditResponse] = []
    errors: list[BatchItemError] = []

    for idx, conv in enumerate(payload.conversations):
        try:
            res = container.ingestion_service.ingest_conversation(conv)
            results.append(AuditResponse(decision=res.decision, deduplicated=res.deduplicated))
        except Exception as exc:
            errors.append(
                BatchItemError(
                    index=idx,
                    conversation_id=conv.conversation_id,
                    error=str(exc),
                )
            )

    return BatchIngestResponse(
        total=len(payload.conversations),
        succeeded=len(results),
        failed=len(errors),
        results=results,
        errors=errors,
    )


@router.get("/api/v1/audits", response_model=AuditListResponse, tags=["audits"])
def list_audits(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    outcome: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    data_origin: str | None = Query(default=None),
    search: str | None = Query(default=None),
    container: AppContainer = Depends(get_container),
) -> AuditListResponse:
    """List audited conversations with pagination and filters."""
    items, total = container.audit_repo.list_decisions(
        page=page,
        page_size=page_size,
        outcome=outcome,
        severity=severity,
        agent_id=agent_id,
        data_origin=data_origin,
        search=search,
    )
    return AuditListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get(
    "/api/v1/audits/verify-chain",
    response_model=ChainVerificationResponse,
    tags=["audits"],
)
def verify_audit_chain_endpoint(
    container: AppContainer = Depends(get_container),
) -> ChainVerificationResponse:
    """Verify integrity of the cryptographic audit hash chain."""
    res = container.audit_repo.verify_chain()
    return ChainVerificationResponse(
        valid=res.valid,
        checked_records=res.checked_records,
        head_sequence=res.head_sequence,
        head_hash=res.head_hash,
        broken_at_sequence=res.broken_at_sequence,
        reason=res.reason,
        guarantees=[
            "Detects any post-write mutation to outcomes, findings, timestamps, or record hashes.",
            "Detects row deletion, insertion, or sequence reordering across persisted audit rows.",
        ],
        limitations=[
            "Does not prevent a privileged DB administrator from truncating and recomputing the entire chain from sequence 1 unless head_hash is anchored externally.",
            "Does not verify truthfulness of caller-submitted transcripts prior to ingestion.",
        ],
    )


@router.get("/api/v1/audits/{audit_id}", tags=["audits"])
def get_audit_detail(
    audit_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    """Retrieve a single audit record including evidence and invariant verification trace."""
    found = container.audit_repo.get_by_audit_id(audit_id)
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit record not found.")
    decision, _ = found
    return decision.model_dump(mode="json")


@router.post("/api/v1/audits/{audit_id}/replay", response_model=ReplayResponse, tags=["audits"])
def replay_audit_endpoint(
    audit_id: str,
    container: AppContainer = Depends(get_container),
) -> ReplayResponse:
    """Replay a stored audit snapshot against current policy & AI evaluators."""
    res = container.ingestion_service.replay_audit(audit_id)
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit record not found.")
    return ReplayResponse(**res.__dict__)


@router.get("/api/v1/dashboard/summary", tags=["dashboard"])
def dashboard_summary(
    data_origin: str | None = Query(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    """Return aggregated live safety operations metrics from the audit database."""
    summary = container.audit_repo.dashboard_summary(data_origin=data_origin)
    summary["runtime_metrics"] = container.metrics.snapshot()
    summary["policy_set_version"] = container.policy_engine.policy_set_version
    summary["ai_provider"] = container.ai_analyzer.provider.provider_name
    summary["ai_circuit_breaker"] = container.ai_analyzer.circuit_breaker.state
    return summary


@router.get("/api/v1/policies", response_model=PolicyCatalogResponse, tags=["policies"])
def list_policies(
    container: AppContainer = Depends(get_container),
) -> PolicyCatalogResponse:
    """Expose active declarative safety policies and profiles."""
    cat = container.policy_engine.catalog
    return PolicyCatalogResponse(
        version=cat.version,
        catalog_sha256=cat.catalog_sha256,
        profiles={name: prof.enabled_policies for name, prof in cat.profiles.items()},
        policies=[
            {
                "policy_id": p.policy_id,
                "version": p.version,
                "category": p.category.value,
                "severity": p.severity.value,
                "title": p.title,
                "description": p.description.strip(),
                "evaluator": p.evaluator,
                "remediation": p.remediation.value,
                "mandatory_escalation": p.mandatory_escalation,
                "false_positive_risk": p.false_positive_risk.strip(),
                "limitations": p.limitations.strip(),
            }
            for p in cat.policies
        ],
    )
