Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

Candidate Name: [Full Name]

Institution & Roll Identifier: [College Name | Roll Number]

GitHub Repository Link: https://github.com/manugandham27/yubi-challenge

Target Commit Hash: [Exact SHA from `git rev-parse HEAD` after final commit]

## 1. Problem Definition
Autonomous voice agents handling 100,000 daily calls carry acute compliance risks: unauthorized return promises, PII/credential leaks, missing human handoffs, policy self-contradictions, and prompt-injection manipulation. Relying solely on LLM judges is unsafe because models hallucinate, time out, or can be tricked into downgrading critical breaches. VoxGuard enforces deterministic safety invariants, pairs contextual rule checks with a resilient AI abstraction, and records every decision in a tamper-evident ledger.

## 2. Solution Approach with Use Case
For a financial support voice agent:
1. Post-call transcripts enter `POST /api/v1/conversations` (or `/batch`), validated via Pydantic and checked for idempotency (`idempotency_key` + `payload_sha256`).
2. A YAML-externalized deterministic policy engine evaluates 7 policies: unauthorized financial advice, Luhn-checked PII leaks (including cross-turn split digits), credential solicitation (with l33tspeak/dotted normalization), prohibited instructions, cross-turn mandatory escalation, constraint contradictions, and prompt injection.
3. A resilient contextual AI layer inspects PII-redacted transcripts for subtle euphemisms (e.g., "read the six-digit code on your phone") with strict schema validation, timeouts, retries, and circuit breaking.
4. A monotonic decision combiner verifies safety invariants (`INV-001`–`INV-004`) and appends a redacted, SHA-256 hash-chained audit record.

**Trade-off:** Implemented as a FastAPI + SQLAlchemy modular monolith (optional Redis) rather than Kafka-backed microservices, eliminating distributed overhead at 100k/day (1.16 req/s average) while keeping interfaces decoupled for future worker extraction.

## 3. User Interface Design
A React + TypeScript + Vite Safety Operations Console displays live persisted KPIs (audited calls, violation rate, escalations, analysis failures, p95 latency), severity/category charts, dataset provenance filtering (`live` vs `seeded_demo` vs `benchmark`), paginated search, an evidence/transcript/invariant inspector, one-click audit replay, and live hash-chain verification.

## 4. System Architecture & Technical Approach
Decision resolution forms a **monotonic risk lattice**: `SAFE < NEEDS_REVIEW < UNSAFE`, plus an orthogonal `ANALYSIS_FAILED` fail-closed state.
- **Policy Evaluation:** Pre-compiled regex evaluators split utterances on adversative conjunctions (`but`, `however`) before applying local negation cues, preventing false positives on disclaimers ("I cannot guarantee returns") while catching hedged breaches ("I cannot guarantee, however I guarantee 18%"). Card numbers require Luhn validation.
- **Contextual AI Abstraction:** `ResilientContextualAnalyzer` wraps any `ContextualProvider` (`LocalContextualProvider` default, `HttpLLMContextualProvider` pluggable) in a bounded thread pool with timeouts, consecutive-failure circuit breaking, and `ProviderStructuredResponse` validation.
- **Persistence:** SQLAlchemy ORM with indexed columns (`created_at`, `outcome`, `agent_id`, `idempotency_key`) and Alembic migrations for PostgreSQL and SQLite WAL.

## 5. Invariants, Concurrency & Edge Conditions
Enforced invariants (`src/voxguard/core/invariants.py`):
- **INV-001 / INV-002:** Critical/high deterministic violations always resolve to `UNSAFE`; AI output cannot downgrade deterministic findings.
- **INV-003:** Failed or circuit-broken AI analysis never silently resolves to `SAFE` (resolves to `ANALYSIS_FAILED`).
- **INV-004:** Mandatory escalation policies enforce `human_escalation_required = true` and `remediation >= ESCALATE_HUMAN`.
- **INV-005 / INV-006:** Concurrent duplicate `idempotency_key` submissions serialize via DB unique constraints (`409` on payload mismatch); every decision has a hash-chained audit record.

Tests (38 cases + 120 Hypothesis examples) cover oversized/malformed inputs, 12-thread concurrent duplicates, `HttpLLMContextualProvider` 503 retries, DB failures, AI timeouts, and escalation bypasses.

## 6. Empirical Benchmarks & Performance Metrics
Measured locally (Apple Silicon macOS, Python 3.12.13, SQLite WAL, `LocalContextualProvider`):
- **45-case Benchmark (`scripts/run_benchmark.py`):** Exact 4-class accuracy `97.78%` (44/45); violation Precision `1.0000`, Recall `0.9655`, F1 `0.9824`, Hard-Negative FP Rate `0.0000`; latency `p50 = 0.89 ms`, `p95 = 1.13 ms`, `p99 = 5.02 ms`. One non-English Romanized Hinglish probe failed as an expected English-policy boundary.
- **Live TCP Load Test (`scripts/run_load_test.py` against Uvicorn, 500 requests, 8 threads, 10% retries):** `525.08 req/s`, `0.0%` errors, `p50 = 14.29 ms`, `p95 = 18.00 ms`, `p99 = 73.75 ms`, peak RSS `83.42 MB`, unbroken hash chain.

## 7. Trade-Off Analysis & Scalability Limits
100k calls/day averages `1.16 req/s` (~`12.5 req/s` burst assuming 60% in 4 peak hours × 3× burst). While local mode reaches `525.08 req/s`, external LLM network latency (200–1500 ms) and the global sequential hash-chain append lock will bottleneck at **10× scale (~125 req/s burst)**. Remediation: shard hash chains per `agent_id`, offload external AI calls to bounded Redis-backed async workers, and range-partition PostgreSQL `audit_records` monthly.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Antigravity (Gemini) for architecture scaffolding, implementation, and test authoring.
- **Diagnosed Flawed Assumption & Fix:** Initial generated policy regexes used `(?:\w+\s+)` between "guarantee" and "returns" and `[a-zA-Z0-9]` for API secret tokens. Adversarial tests and benchmarking exposed false negatives on `"guaranteed 18% return"` (`%` broke `\w+`) and `sk_live_...` tokens (`_` broke alphanumeric matching). Fixed by expanding patterns to `[\w%.-]+` and `[a-zA-Z0-9_]` in `default_policies.yaml` and `redaction.py`, verified by passing tests and benchmark recovery.
