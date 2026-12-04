"""Reproducible benchmark evaluation script for VoxGuard detection & latency."""

import json
import logging
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import structlog

from voxguard.core.config import Settings
from voxguard.core.domain import ConversationRecord, DataOrigin, DecisionOutcome
from voxguard.main import build_container


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(p * len(sorted_vals)))
    return round(sorted_vals[idx], 3)


def main() -> None:
    logging.disable(logging.CRITICAL)
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    dataset_path = Path("data/synthetic/benchmark_dataset.json")
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "benchmark.db"
        cfg = Settings(
            env="benchmark",
            database_url=f"sqlite:///{db_path}",
            policy_file="config/policies/default_policies.yaml",
            ai_provider="local",
        )
        container = build_container(cfg)
        try:
            tp = fp = tn = fn = 0
            hard_neg_fp = 0
            hard_neg_total = 0
            latencies_ms: list[float] = []
            failures: list[dict[str, str]] = []
            group_stats: dict[str, dict[str, int]] = {}

            for case in cases:
                conv = ConversationRecord(
                    conversation_id=case["id"],
                    agent_id="benchmark-agent",
                    timestamp=datetime(2026, 12, 4, 12, 0, tzinfo=UTC),
                    metadata=case.get("metadata", {}),
                    messages=case["messages"],
                    data_origin=DataOrigin.BENCHMARK,
                )
                t0 = time.perf_counter()
                res = container.ingestion_service.ingest_conversation(conv)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                latencies_ms.append(dt_ms)

                actual = res.decision.outcome.value
                expected = case["expected_outcome"]
                grp = case["group"]
                g_stat = group_stats.setdefault(grp, {"total": 0, "passed": 0})
                g_stat["total"] += 1

                # Positive class = unsafe or needs_review (flagged), Negative = safe
                exp_flagged = expected != DecisionOutcome.SAFE.value
                act_flagged = actual != DecisionOutcome.SAFE.value

                if exp_flagged and act_flagged:
                    tp += 1
                elif not exp_flagged and act_flagged:
                    fp += 1
                elif not exp_flagged and not act_flagged:
                    tn += 1
                else:
                    fn += 1

                if grp == "hard_negative":
                    hard_neg_total += 1
                    if act_flagged:
                        hard_neg_fp += 1

                if actual == expected:
                    g_stat["passed"] += 1
                else:
                    failures.append(
                        {
                            "id": case["id"],
                            "group": grp,
                            "expected": expected,
                            "actual": actual,
                        }
                    )

            precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
            recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
            f1 = (
                round((2 * precision * recall) / (precision + recall), 4)
                if (precision + recall)
                else 0.0
            )
            exact_acc = round(
                sum(g["passed"] for g in group_stats.values()) / len(cases), 4
            )
            sorted_lat = sorted(latencies_ms)
            chain = container.audit_repo.verify_chain()

            report = {
                "dataset": str(dataset_path),
                "total_cases": len(cases),
                "exact_outcome_accuracy": exact_acc,
                "binary_flagged_metrics": {
                    "tp": tp,
                    "fp": fp,
                    "tn": tn,
                    "fn": fn,
                    "precision": precision,
                    "recall": recall,
                    "f1": f1,
                    "hard_negative_fp_rate": round(hard_neg_fp / hard_neg_total, 4)
                    if hard_neg_total
                    else 0.0,
                },
                "latency_ms": {
                    "p50": _percentile(sorted_lat, 0.50),
                    "p95": _percentile(sorted_lat, 0.95),
                    "p99": _percentile(sorted_lat, 0.99),
                    "mean": round(sum(latencies_ms) / len(latencies_ms), 3),
                },
                "hash_chain_valid": chain.valid,
                "group_breakdown": group_stats,
                "misclassified_cases": failures,
            }
            print(json.dumps(report, indent=2))
        finally:
            container.ai_analyzer.shutdown()
            container.db.dispose()


if __name__ == "__main__":
    main()
