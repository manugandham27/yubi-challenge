"""In-process thread-safe operational metrics collector."""

import threading
from collections import deque


class MetricsCollector:
    """Tracks real-time request throughput, latency percentiles, and failure counters."""

    def __init__(self, window_size: int = 5000) -> None:
        self._lock = threading.Lock()
        self._latencies_ms: deque[float] = deque(maxlen=window_size)
        self._counters: dict[str, int] = {
            "requests_total": 0,
            "deduplicated_hits": 0,
            "outcome_safe": 0,
            "outcome_needs_review": 0,
            "outcome_unsafe": 0,
            "outcome_analysis_failed": 0,
            "human_escalations": 0,
            "ai_failures": 0,
            "rate_limited": 0,
            "validation_errors": 0,
        }

    def record_audit(
        self,
        *,
        outcome: str,
        latency_ms: float,
        human_escalation: bool,
        ai_failed: bool,
        deduplicated: bool,
    ) -> None:
        with self._lock:
            self._counters["requests_total"] += 1
            if deduplicated:
                self._counters["deduplicated_hits"] += 1
            key = f"outcome_{outcome}"
            self._counters[key] = self._counters.get(key, 0) + 1
            if human_escalation:
                self._counters["human_escalations"] += 1
            if ai_failed:
                self._counters["ai_failures"] += 1
            self._latencies_ms.append(latency_ms)

    def increment(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[key] = self._counters.get(key, 0) + amount

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            lats = sorted(self._latencies_ms)
            counters = dict(self._counters)

        def pct(p: float) -> float:
            if not lats:
                return 0.0
            idx = min(len(lats) - 1, int(p * len(lats)))
            return round(lats[idx], 3)

        return {
            "counters": counters,
            "latency_ms": {
                "sample_count": len(lats),
                "p50": pct(0.50),
                "p95": pct(0.95),
                "p99": pct(0.99),
            },
        }
