"""FastAPI application entrypoint and dependency wiring for VoxGuard."""

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from voxguard.analysis.base import CircuitBreaker, ContextualProvider, ResilientContextualAnalyzer
from voxguard.analysis.external_adapter import HttpLLMContextualProvider
from voxguard.analysis.local_analyzer import LocalContextualProvider
from voxguard.api.deps import AppContainer
from voxguard.api.routes import router
from voxguard.audit.repository import AuditRepository
from voxguard.core.config import PROJECT_ROOT, Settings, get_settings
from voxguard.core.domain import ConversationRecord, DataOrigin
from voxguard.database.session import DatabaseManager
from voxguard.monitoring.logging import configure_logging
from voxguard.monitoring.metrics import MetricsCollector
from voxguard.policies.engine import PolicyEngine
from voxguard.policies.loader import load_policy_catalog
from voxguard.services.cache import RateLimitAndCacheBackend
from voxguard.services.decision_engine import DecisionEngine
from voxguard.services.ingestion import IngestionService


def _build_provider(settings: Settings) -> ContextualProvider:
    if settings.ai_provider == "http":
        return HttpLLMContextualProvider(
            api_url=settings.ai_api_url,
            api_key=settings.ai_api_key,
            model_name=settings.ai_model,
            timeout_seconds=settings.ai_timeout_seconds,
        )
    return LocalContextualProvider()


def build_container(
    settings: Settings,
    *,
    provider_override: ContextualProvider | None = None,
) -> AppContainer:
    """Construct wired runtime container (supports test dependency overrides)."""
    db = DatabaseManager(
        database_url=settings.database_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
    )
    db.create_schema()

    catalog = load_policy_catalog(settings.resolve_policy_path())
    policy_engine = PolicyEngine(catalog)

    provider = provider_override or _build_provider(settings)
    breaker = CircuitBreaker(
        failure_threshold=settings.ai_circuit_breaker_threshold,
        cooldown_seconds=settings.ai_circuit_breaker_cooldown_seconds,
    )
    ai_analyzer = ResilientContextualAnalyzer(
        provider=provider,
        timeout_seconds=settings.ai_timeout_seconds,
        max_retries=settings.ai_max_retries,
        circuit_breaker=breaker,
        redact_before_ai=settings.redact_before_ai,
    )
    decision_engine = DecisionEngine(
        low_confidence_threshold=settings.ai_low_confidence_threshold
    )
    audit_repo = AuditRepository(db=db, retention_days=settings.audit_retention_days)
    metrics = MetricsCollector()
    cache = RateLimitAndCacheBackend(
        redis_url=settings.redis_url,
        limit_per_minute=settings.rate_limit_per_minute,
    )
    ingestion_service = IngestionService(
        settings=settings,
        policy_engine=policy_engine,
        ai_analyzer=ai_analyzer,
        decision_engine=decision_engine,
        audit_repo=audit_repo,
        metrics=metrics,
    )
    return AppContainer(
        settings=settings,
        db=db,
        policy_engine=policy_engine,
        ai_analyzer=ai_analyzer,
        audit_repo=audit_repo,
        ingestion_service=ingestion_service,
        cache=cache,
        metrics=metrics,
    )


def create_app(
    settings: Settings | None = None,
    *,
    provider_override: ContextualProvider | None = None,
) -> FastAPI:
    """Create and configure the VoxGuard FastAPI application."""
    cfg = settings or get_settings()
    configure_logging()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        container = build_container(cfg, provider_override=provider_override)
        # Auto-seed demo conversations on serverless cold starts when DB is empty
        if os.getenv("VERCEL") and container.audit_repo.dashboard_summary()["total_conversations"] == 0:
            demo_path = PROJECT_ROOT / "data" / "synthetic" / "demo_conversations.json"
            if demo_path.exists():
                for item in json.loads(demo_path.read_text(encoding="utf-8")):
                    item["data_origin"] = DataOrigin.SEEDED_DEMO.value
                    container.ingestion_service.ingest_conversation(
                        ConversationRecord.model_validate(item)
                    )
        app.state.container = container
        try:
            yield
        finally:
            container.ai_analyzer.shutdown()
            container.db.dispose()

    app = FastAPI(
        title="VoxGuard Safety & Invariant Verification Platform",
        version="0.1.0",
        description="Deterministic policy enforcement and contextual auditing for AI voice agents.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def enforce_payload_size(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > cfg.max_payload_bytes:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={
                            "detail": f"Request payload exceeds max size ({cfg.max_payload_bytes} bytes)."
                        },
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )
        return await call_next(request)

    app.include_router(router)

    dist_dir = Path(cfg.frontend_dist_dir)
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        @app.get("/", include_in_schema=False)
        def serve_spa_root():
            return FileResponse(str(dist_dir / "index.html"))

    return app


app = create_app()
