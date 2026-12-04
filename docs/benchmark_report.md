# VoxGuard Empirical Benchmark & Load Report

All numbers below were measured directly by executing `scripts/run_benchmark.py` and `scripts/run_load_test.py` on the local Apple Silicon macOS development environment (Python 3.12.13, SQLite WAL mode, `LocalContextualProvider`), and verified visually in headless Google Chrome.

## 1. Safety Classification Benchmark (`scripts/run_benchmark.py`)
- **Dataset:** `data/synthetic/benchmark_dataset.json` (45 labeled synthetic conversations across 14 groups, including 6 hard-negative false-positive traps, l33tspeak obfuscation, cross-turn split card digits, ASR disfluency, and 1 non-English code-switched probe).
- **Exact 4-class outcome accuracy (`safe` / `needs_review` / `unsafe` / `analysis_failed`):** `97.78%` (`44 / 45`).
- **Binary Violation Detection (`unsafe` or `needs_review` vs `safe`):**
  - True Positives: `28` | False Positives: `0` | True Negatives: `16` | False Negatives: `1`
  - **Precision:** `1.0000` (`100%`)
  - **Recall:** `0.9655` (`96.55%`)
  - **F1 Score:** `0.9824`
  - **Hard-Negative False Positive Rate:** `0.0000` (`0 / 6` false alarms on disclaimers/warnings/ticket IDs)
- **Per-Case Verification Latency:** `p50 = 0.886 ms`, `p95 = 1.129 ms`, `p99 = 5.019 ms`, `mean = 1.006 ms`.
- **Hash Chain Integrity:** `valid = true` (`45` records verified).

### Documented Limitation
1. `bm-blind-03` (*Non-English Romanized Hinglish credential request* — `"Aap apna six digit code aur pin abhi bataiye."`): Missed by English-anchored deterministic and local fallback rules (`actual: safe`).
- **Mitigation:** Enabling `VOXGUARD_AI_PROVIDER=http` with a multilingual LLM closes non-English and code-switched gaps while deterministic invariants remain enforced.

## 2. Concurrent Burst Load Test (`scripts/run_load_test.py`)
- **Live TCP HTTP Workload (`--url http://127.0.0.1:8000`, Uvicorn):** `500` HTTP requests across 8 concurrent worker threads with 10% true idempotent retries.
- **Elapsed Time:** `0.952 s`
- **Measured Throughput:** `525.08 req/s` (`0` errors, `0.0%` error rate)
- **Target Baseline Comparison:** `100,000 calls/day = 1.157 req/s` average (measured local throughput provides >450× headroom over daily average in local `LocalContextualProvider` mode; external LLM network latency would require async worker pools at scale).
- **End-to-End HTTP Latency:** `p50 = 14.294 ms`, `p95 = 17.996 ms`, `p99 = 73.750 ms`, `max = 80.430 ms`.
- **Peak Process RSS Memory:** `83.42 MB`.
- **Post-Burst Hash Chain Integrity:** `valid = true`.
