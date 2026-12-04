"""FastAPI dependency container stored on app.state."""

from dataclasses import dataclass

from fastapi import Request

from voxguard.analysis.base import ResilientContextualAnalyzer
from voxguard.audit.repository import AuditRepository
from voxguard.core.config import Settings
from voxguard.database.session import DatabaseManager
from voxguard.monitoring.metrics import MetricsCollector
from voxguard.policies.engine import PolicyEngine
from voxguard.services.cache import RateLimitAndCacheBackend
from voxguard.services.ingestion import IngestionService


@dataclass
class AppContainer:
    """Holds initialized runtime singletons for FastAPI request handlers."""

    settings: Settings
    db: DatabaseManager
    policy_engine: PolicyEngine
    ai_analyzer: ResilientContextualAnalyzer
    audit_repo: AuditRepository
    ingestion_service: IngestionService
    cache: RateLimitAndCacheBackend
    metrics: MetricsCollector


def get_container(request: Request) -> AppContainer:
    """Retrieve application container from FastAPI app state."""
    return request.app.state.container
