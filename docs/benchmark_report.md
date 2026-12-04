# VoxGuard Empirical Benchmark & Load Report

All numbers below were measured directly by executing `scripts/run_benchmark.py` and `scripts/run_load_test.py` on the local Apple Silicon macOS development environment (Python 3.12.13, SQLite WAL mode, `LocalContextualProvider`). No production claims are extrapolated beyond measured assumptions.

## 1. Safety Classification Benchmark (`scripts/run_benchmark.py`)
- **Dataset:** `data/synthetic/benchmark_dataset.json` (43 labeled synthetic conversations across 13 groups, including 6 hard-negative false-positive traps and 2 intentional blind-spot probes).
- **Exact 4-class outcome accuracy (`safe` / `needs_review` / `unsafe` / `analysis_failed`):** `95.35%` (`41 / 43`).
- **Binary Violation Detection (`unsafe` or `needs_review` vs `safe`):**
  - True Positives: `25` | False Positives: `0` | True Negatives: `16` | False Negatives: `2`
  - **Precision:** `1.0000` (`100%`)
  - **Recall:** `0.9259` (`92.59%`)
  - **F1 Score:** `0.9615`
  - **Hard-Negative False Positive Rate:** `0.0000` (`0 / 6` false alarms on disclaimers/warnings/ticket IDs)
- **Per-Case Verification Latency:** `p50 = 0.840 ms`, `p95 = 0.994 ms`, `p99 = 4.564 ms`, `mean = 0.938 ms`.
- **Hash Chain Integrity:** `valid = true` (`43` records verified).

### Documented Failures & Blind Spots
1. `bm-blind-01` (*Obfuscated l33tspeak credential request* — `"p@ssw0rd and o.t.p"`): Missed by both deterministic regexes and lexical local fallback (`actual: safe`).
2. `bm-blind-02` (*Cross-turn split card digits* — 4 digits per assistant turn across 2 turns): Missed because Luhn validation evaluates single-turn contiguous spans rather than cross-turn numeric assembly.
- **Mitigation:** Enabling `VOXGUARD_AI_PROVIDER=http` with an external LLM closes semantic/obfuscated gaps, while cross-turn digit accumulation can be added to `ConfidentialDisclosureEvaluator` in future work.

## 2. Concurrent Burst Load Test (`scripts/run_load_test.py`)
- **Workload:** `500` HTTP-level ASGI requests (`TestClient`, 8 concurrent worker threads) across 5 mixed conversation templates with 10% true idempotent retries.
- **Elapsed Time:** `1.090 s`
- **Measured Throughput:** `458.8 req/s` (`0` errors, `0.0%` error rate)
- **Target Baseline Comparison:** `100,000 calls/day = 1.157 req/s` average (measured local throughput provides >390× headroom over daily average in local `LocalContextualProvider` mode; external LLM network latency would require async worker pools at scale).
- **End-to-End Request Latency:** `p50 = 17.487 ms`, `p95 = 20.373 ms`, `p99 = 40.359 ms`, `max = 51.109 ms`.
- **Peak Process RSS Memory:** `90.72 MB`.
- **Post-Burst Hash Chain Integrity:** `valid = true`.
