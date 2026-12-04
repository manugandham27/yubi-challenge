"""Shared pytest fixtures for VoxGuard test suites."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from voxguard.analysis.base import ContextualProvider
from voxguard.core.config import Settings
from voxguard.main import create_app


@pytest.fixture()
def tmp_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "test_voxguard.db"
    return Settings(
        env="test",
        database_url=f"sqlite:///{db_file}",
        policy_file="config/policies/default_policies.yaml",
        ai_provider="local",
        ai_timeout_seconds=1.5,
        ai_max_retries=1,
        ai_circuit_breaker_threshold=2,
        ai_circuit_breaker_cooldown_seconds=1.0,
        redact_before_storage=True,
        redact_before_ai=True,
    )


@pytest.fixture()
def client(tmp_settings: Settings) -> TestClient:
    app = create_app(tmp_settings)
    with TestClient(app) as tc:
        yield tc


@pytest.fixture()
def client_factory(tmp_path: Path):
    def _build(
        provider: ContextualProvider,
        *,
        timeout_seconds: float = 0.2,
        max_retries: int = 1,
        breaker_threshold: int = 2,
    ) -> TestClient:
        db_file = tmp_path / f"test_{id(provider)}.db"
        cfg = Settings(
            env="test",
            database_url=f"sqlite:///{db_file}",
            policy_file="config/policies/default_policies.yaml",
            ai_provider="local",
            ai_timeout_seconds=timeout_seconds,
            ai_max_retries=max_retries,
            ai_circuit_breaker_threshold=breaker_threshold,
            ai_circuit_breaker_cooldown_seconds=1.0,
        )
        app = create_app(cfg, provider_override=provider)
        return TestClient(app)

    return _build
