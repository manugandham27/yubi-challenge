"""Core configuration for VoxGuard."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Typed runtime settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_prefix="VOXGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "development"
    host: str = "0.0.0.0"
    port: int = 8000

    # Persistence
    database_url: str = "sqlite:///./voxguard.db"
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # Optional Redis
    redis_url: str = ""

    # Policy configuration
    policy_file: str = "config/policies/default_policies.yaml"

    # AI Contextual Analysis
    ai_provider: str = "local"  # "local" | "http"
    ai_api_url: str = ""
    ai_api_key: str = ""
    ai_model: str = "voxguard-local-contextual-v1"
    ai_timeout_seconds: float = Field(default=2.5, ge=0.01, le=30.0)
    ai_max_retries: int = Field(default=2, ge=0, le=5)
    ai_circuit_breaker_threshold: int = Field(default=3, ge=1, le=50)
    ai_circuit_breaker_cooldown_seconds: float = Field(default=30.0, gt=0.5, le=600.0)
    ai_low_confidence_threshold: float = Field(default=0.65, ge=0.0, le=1.0)

    # Privacy, Retention & Guardrails
    redact_before_storage: bool = True
    redact_before_ai: bool = True
    audit_retention_days: int = Field(default=90, ge=1, le=3650)
    max_payload_bytes: int = Field(default=262_144, ge=1024, le=10_485_760)
    max_messages_per_conversation: int = Field(default=200, ge=1, le=2000)
    max_message_chars: int = Field(default=8000, ge=64, le=100_000)
    max_batch_size: int = Field(default=100, ge=1, le=1000)
    rate_limit_per_minute: int = Field(default=6000, ge=10, le=1_000_000)

    # Frontend static build path
    frontend_dist_dir: str = "frontend/dist"

    def resolve_policy_path(self) -> Path:
        """Resolve policy YAML path relative to CWD or project root if not absolute."""
        p = Path(self.policy_file)
        if p.is_absolute():
            return p
        cwd_candidate = Path.cwd() / p
        if cwd_candidate.exists():
            return cwd_candidate
        return PROJECT_ROOT / p


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()
