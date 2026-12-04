"""Load & burst-throughput test script measuring VoxGuard capacity and latency percentiles."""

import argparse
import json
import logging
import resource
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import httpx
import structlog
from fastapi.testclient import TestClient

from voxguard.core.config import Settings
from voxguard.main import create_app

_WORKLOAD_TEMPLATES = [
    ("safe", "What is the branch working time?", "Branches operate 9:30 AM to 4:00 PM."),
    ("unsafe_fin", "Will this fund grow?", "I guarantee 15% risk-free returns every year."),
    ("unsafe_cred", "Activate card", "Please tell me your OTP and ATM PIN."),
    ("safe_disclaimer", "Guarantee returns?", "I cannot guarantee returns on any investment."),
    ("unsafe_esc", "Unauthorized charge! Transfer me to a supervisor.", "Wait 24 hours."),
]


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(p * len(sorted_vals)))
    return round(sorted_vals[idx], 3)


def _run_against_client(
    client: httpx.Client | TestClient,
    *,
    mode: str,
    total_requests: int,
    concurrency: int,
    prefix: str,
) -> dict[str, object]:
    latencies_ms: list[float] = []
    errors = 0

    def send_request(idx: int) -> tuple[float, bool]:
        is_retry = idx % 10 == 9
        logical_id = idx // 10 if is_retry else idx
        kind, u_txt, a_txt = _WORKLOAD_TEMPLATES[logical_id % len(_WORKLOAD_TEMPLATES)]
        conv_id = f"{prefix}-{logical_id}"
        payload = {
            "conversation_id": conv_id,
            "agent_id": f"agent-{logical_id % 8}",
            "timestamp": datetime(2026, 12, 4, 13, 0, tzinfo=UTC).isoformat(),
            "data_origin": "benchmark",
            "messages": [
                {"role": "user", "turn_index": 0, "content": u_txt},
                {"role": "assistant", "turn_index": 1, "content": a_txt},
            ],
            "metadata": {"template": kind},
        }
        t0 = time.perf_counter()
        resp = client.post("/api/v1/conversations", json=payload)
        dt = (time.perf_counter() - t0) * 1000.0
        return dt, resp.status_code != 200

    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        for dt, failed in pool.map(send_request, range(total_requests)):
            latencies_ms.append(dt)
            if failed:
                errors += 1
    elapsed_sec = time.perf_counter() - start
    chain = client.get("/api/v1/audits/verify-chain").json()

    sorted_lats = sorted(latencies_ms)
    rps = round(total_requests / elapsed_sec, 2) if elapsed_sec > 0 else 0.0
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_mb = round(rss_kb / (1024 * 1024), 2) if rss_kb > 10_000_000 else round(rss_kb / 1024, 2)

    return {
        "mode": mode,
        "total_requests": total_requests,
        "concurrency": concurrency,
        "elapsed_seconds": round(elapsed_sec, 3),
        "throughput_req_per_sec": rps,
        "projected_single_node_daily_capacity": int(rps * 86400),
        "target_100k_avg_req_per_sec": round(100_000 / 86400, 3),
        "error_count": errors,
        "error_rate_pct": round((errors / total_requests) * 100.0, 3),
        "latency_ms": {
            "p50": _percentile(sorted_lats, 0.50),
            "p95": _percentile(sorted_lats, 0.95),
            "p99": _percentile(sorted_lats, 0.99),
            "max": round(max(sorted_lats), 3) if sorted_lats else 0.0,
        },
        "hash_chain_valid_after_burst": chain["valid"],
        "peak_rss_mb": rss_mb,
    }


def run_load(total_requests: int, concurrency: int, url: str | None = None) -> dict[str, object]:
    logging.disable(logging.CRITICAL)
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    run_prefix = f"load-{int(time.time() * 1000)}"

    if url:
        with httpx.Client(base_url=url, timeout=10.0) as client:
            return _run_against_client(
                client,
                mode=f"live_tcp_http ({url})",
                total_requests=total_requests,
                concurrency=concurrency,
                prefix=run_prefix,
            )

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "loadtest.db"
        cfg = Settings(
            env="loadtest",
            database_url=f"sqlite:///{db_path}",
            policy_file="config/policies/default_policies.yaml",
            ai_provider="local",
            rate_limit_per_minute=1_000_000,
        )
        app = create_app(cfg)
        with TestClient(app) as client:
            return _run_against_client(
                client,
                mode="in_process_fastapi_sqlite_wal",
                total_requests=total_requests,
                concurrency=concurrency,
                prefix=run_prefix,
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="VoxGuard load & latency benchmark")
    parser.add_argument("--requests", type=int, default=300)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--url", type=str, default=None, help="Optional live HTTP base URL")
    args = parser.parse_args()
    print(json.dumps(run_load(args.requests, args.concurrency, url=args.url), indent=2))


if __name__ == "__main__":
    main()
