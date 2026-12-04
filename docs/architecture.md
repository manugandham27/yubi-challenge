# VoxGuard System Architecture

## 1. Architectural Style
VoxGuard is structured as a **modular monolith** in Python 3.12 + FastAPI. Rather than introducing premature microservices or distributed message brokers for a baseline deployment, all verification stages execute deterministically inside a well-bounded pipeline with clean interfaces so components (persistence, rate limiting, contextual AI provider) can scale out independently when needed.

```text
Voice Agent / Batch Caller
         │  POST /api/v1/conversations(.batch)
         ▼
┌──────────────────────────────────────────────────────────┐
│ FastAPI API Layer (Payload Limit, Pydantic Validation,   │
│ Redis / In-Memory Rate Limiter)                          │
└─────────────────────────┬────────────────────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│ Ingestion Service                                        │
│ 1. Compute canonical payload_sha256 & idempotency_key    │
│ 2. Fast-path idempotency check (prevents double audits)  │
└─────────────────────────┬────────────────────────────────┘
          ┌───────────────┴───────────────┐
          ▼                               ▼
┌──────────────────────┐        ┌──────────────────────────┐
│ Deterministic Policy │        │ Contextual AI Analyzer   │
│ Engine (YAML rules,  │        │ (PII-redacted input,     │
│ clause negation,     │        │ timeout, bounded retry,  │
│ Luhn, cross-turn     │        │ circuit breaker, schema  │
│ escalation & contra) │        │ validation, local/HTTP)  │
└──────────┬───────────┘        └─────────────┬────────────┘
           └──────────────┬───────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│ Monotonic Decision Engine & Invariant Verifier           │
│ Enforces INV-001 .. INV-004 (Fail-closed, Non-override)  │
└─────────────────────────┬────────────────────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│ Tamper-Evident Audit Repository (PostgreSQL / SQLite WAL)│
│ PII Redaction + Sequential SHA-256 Hash Chain            │
└──────────────────────────────────────────────────────────┘
```

## 2. Scale Analysis (100,000 Daily Calls -> 1,000,000 Daily Calls at 10×)
- **Average daily throughput for 100,000 calls/day:** `100,000 / 86,400 s = 1.157 calls/sec`.
- **Realistic business-hour peak (60% of calls inside 4 peak hours = 14,400 s, plus 3× burst factor):**
  - Peak sustained: `(60,000 / 14,400) = 4.17 calls/sec`.
  - Burst concurrency (3×): `~12.5 calls/sec`.
- **10× Scale (1,000,000 calls/day):**
  - Average: `11.57 calls/sec`; Peak burst: `~125 calls/sec`.
  - **Primary bottlenecks at 10× scale:**
    1. *Global sequential hash-chain append lock*: serializing `sequence_number` globally limits single-writer throughput to one serialized transaction at a time. **Remediation:** shard audit hash chains per `agent_id` or `tenant_id` (or hourly epoch Merkle trees) so writes parallelize across partitions without losing tamper evidence.
    2. *External LLM network latency (200–1500 ms/call)*: synchronous HTTP calls exhaust FastAPI worker threads under burst traffic. **Remediation:** offload contextual AI inspection for non-blocking post-call auditing to bounded async worker pools (Redis Streams / Celery) with backpressure `429` shedding while keeping deterministic critical rules synchronous at sub-millisecond latency.
    3. *Database growth (~100k–1M rows/day)*: B-tree index bloat on `audit_records`. **Remediation:** monthly range partitioning on `created_at` in PostgreSQL + automated retention archival (`expires_at`) to cold object storage.
