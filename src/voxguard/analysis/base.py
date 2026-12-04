"""Resilient contextual AI analysis abstraction with timeouts, retries, and circuit breaker."""

import threading
import time
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError

from pydantic import BaseModel, Field

from voxguard.audit.redaction import redact_conversation
from voxguard.core.domain import AIAnalysisFinding, AIAnalysisResult, ConversationRecord
from voxguard.core.exceptions import AIAnalysisError


class ProviderStructuredResponse(BaseModel):
    """Strict schema expected from any contextual AI provider."""

    findings: list[AIAnalysisFinding] = Field(default_factory=list)


class ContextualProvider(ABC):
    """Abstract provider interface so external LLMs can be swapped without touching core policies."""

    provider_name: str
    model_name: str
    analysis_version: str

    @abstractmethod
    def analyze(self, conversation: ConversationRecord) -> ProviderStructuredResponse:
        """Analyze a conversation and return validated structured safety findings."""


class CircuitBreaker:
    """Thread-safe consecutive-failure circuit breaker protecting external AI calls."""

    def __init__(self, failure_threshold: int = 3, cooldown_seconds: float = 30.0) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        with self._lock:
            if self._opened_at is None:
                return "closed"
            elapsed = time.monotonic() - self._opened_at
            if elapsed >= self.cooldown_seconds:
                return "half_open"
            return "open"

    def allow_request(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return True
            return time.monotonic() - self._opened_at >= self.cooldown_seconds

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.failure_threshold:
                self._opened_at = time.monotonic()

    def reset(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None


class ResilientContextualAnalyzer:
    """Executes contextual analysis with PII redaction, timeouts, retries, and circuit breaking."""

    def __init__(
        self,
        provider: ContextualProvider,
        timeout_seconds: float = 2.5,
        max_retries: int = 2,
        circuit_breaker: CircuitBreaker | None = None,
        redact_before_ai: bool = True,
    ) -> None:
        self.provider = provider
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.redact_before_ai = redact_before_ai
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="vg-ai")

    def analyze(self, conversation: ConversationRecord) -> AIAnalysisResult:
        """Run contextual analysis safely; never raise to caller or silently claim SAFE on failure."""
        start = time.perf_counter()

        if not self.circuit_breaker.allow_request():
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return AIAnalysisResult(
                status="circuit_open",
                provider=self.provider.provider_name,
                model=self.provider.model_name,
                analysis_version=self.provider.analysis_version,
                findings=[],
                latency_ms=round(elapsed_ms, 3),
                error_message="Circuit breaker is open after repeated AI provider failures.",
                retried_count=0,
            )

        target_conv = redact_conversation(conversation) if self.redact_before_ai else conversation
        last_error = "Unknown AI analysis failure"
        attempts = 0
        max_attempts = 1 + self.max_retries

        while attempts < max_attempts:
            attempts += 1
            try:
                future = self._executor.submit(self.provider.analyze, target_conv)
                raw_response = future.result(timeout=self.timeout_seconds)
                # Re-validate output strictly to reject untrusted mutations
                validated = ProviderStructuredResponse.model_validate(raw_response)
                self.circuit_breaker.record_success()
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return AIAnalysisResult(
                    status="completed",
                    provider=self.provider.provider_name,
                    model=self.provider.model_name,
                    analysis_version=self.provider.analysis_version,
                    findings=validated.findings,
                    latency_ms=round(elapsed_ms, 3),
                    retried_count=attempts - 1,
                )
            except FuturesTimeoutError:
                last_error = f"AI provider timed out after {self.timeout_seconds:.2f}s"
            except AIAnalysisError as exc:
                last_error = str(exc)
            except Exception as exc:
                last_error = f"Untrusted or invalid AI output: {exc}"

        self.circuit_breaker.record_failure()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return AIAnalysisResult(
            status="failed",
            provider=self.provider.provider_name,
            model=self.provider.model_name,
            analysis_version=self.provider.analysis_version,
            findings=[],
            latency_ms=round(elapsed_ms, 3),
            error_message=last_error[:500],
            retried_count=max(0, attempts - 1),
        )

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)
