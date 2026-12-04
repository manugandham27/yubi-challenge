# VoxGuard — AI Voice Agent Safety & Invariant Verification

**Yubi Engineering Campus Challenge · Problem 4**

- **Live Demo (Vercel):** https://voxguard-yubi-challenge.vercel.app
- **API Docs (Swagger):** https://voxguard-yubi-challenge.vercel.app/docs

*(Note: The Vercel serverless deployment uses ephemeral `/tmp` SQLite with cold-start demo seeding unless `VOXGUARD_DATABASE_URL` is set to a managed PostgreSQL database.)*

VoxGuard is a layered safety-monitoring, policy-enforcement, and invariant-verification platform for autonomous AI voice agents operating at 100,000+ daily calls. It audits voice-agent transcripts deterministically, augments detection with a resilient contextual AI layer, enforces non-negotiable safety invariants, and persists tamper-evident audit records backed by a cryptographic SHA-256 hash chain and an operations dashboard.

---

## 1. Problem Statement & Product Overview

Autonomous voice agents in financial services face strict compliance and safety risks: unauthorized return promises, PII/credential leaks, missing human handoffs on fraud reports, policy self-contradictions, and prompt-injection manipulation. Relying solely on an LLM judge is unsafe—models can time out, hallucinate, or fail to enforce mandatory rules.

VoxGuard solves this with a fail-closed, auditable pipeline:
1. **Strict Ingestion & Idempotency:** Validates single and batch transcripts, enforces payload/turn bounds, and prevents double audits via `idempotency_key` + `payload_sha256` verification.
2. **Externalized Deterministic Policy Engine:** Evaluates YAML-configured rules (`config/policies/default_policies.yaml`) with clause-level negation suppression, Luhn card validation, cross-turn escalation checks, intra-call contradiction detection, and prompt-injection tracking.
3. **Resilient Contextual AI Layer:** Abstracts semantic inspection behind `ContextualProvider` with PII redaction (`redact_before_ai=true`), strict Pydantic output validation, timeouts, bounded retries, circuit breaking, and a zero-API-key `LocalContextualProvider` fallback.
4. **Safety Invariant Verification:** Enforces invariants (`INV-001`–`INV-006`) so AI outputs can never downgrade deterministic critical/high violations and failed AI analyses never silently resolve to `SAFE`.
5. **Tamper-Evident Audit Chain & Dashboard:** Stores redacted snapshots in PostgreSQL/SQLite linked via sequential SHA-256 hashes, supports audit replay, and exposes a React + TypeScript Safety Operations Console.

---

## 2. System Architecture & Execution Flow

```text
Voice Agent / Batch Caller
         │  POST /api/v1/conversations(.batch)
         ▼
  [FastAPI Validation & Rate Limiter (Redis / In-Memory Fallback)]
         │
         ▼
  [Idempotency Check: idempotency_key + payload_sha256]
         │
         ├──────────────────────────┐
         ▼                          ▼
  [Deterministic Policy      [Contextual AI Analyzer
   Engine (YAML Catalog)]     (Redacted, Timeout, Retry,
         │                     Circuit Breaker, Fallback)]
         └───────────┬──────────────┘
                     ▼
  [Monotonic Decision Engine + Invariant Verifier (INV-001..004)]
                     │
                     ▼
  [Redaction + Sequential SHA-256 Audit Ledger (SQLAlchemy/Alembic)]
                     │
                     ▼
  [React + TypeScript Safety Operations Dashboard]
```

See [docs/architecture.md](docs/architecture.md) for 100k/day and 10× scaling analysis, and [docs/threat_model.md](docs/threat_model.md) for explicit cryptographic hash-chain guarantees and limitations.

---

## 3. Technology Stack & Rationale (All Dependencies Strictly Pinned)

- **Python 3.12 + FastAPI 0.165.1 + Pydantic 2.14.4:** Typed domain contracts, strict input validation, high-throughput ASGI serving.
- **SQLAlchemy 2.1.9 + Alembic 1.20.1 + PostgreSQL (with SQLite WAL default):** Reproducible migrations and zero-external-service local evaluation.
- **Redis 8.2.0 (optional):** Sliding-window distributed rate limiting with automatic in-memory fallback.
- **Pytest 9.2.0 + Hypothesis 6.170.28:** Unit, integration, adversarial, failure-mode, concurrency, and property-based invariant verification.
- **React 19 + TypeScript 5.7 + Vite 6.0:** Lightweight operations dashboard served directly by FastAPI from `frontend/dist`.

---

## 4. One-Command End-to-End Execution (< 3 Minutes)

Run the complete build, schema migration, test suite, demo seeding, empirical benchmark, and load test in a single command:

```bash
make run
```

To launch the live Safety Operations Dashboard and API server after `make run`:

```bash
make serve
```
Then open:
- **Dashboard:** `http://localhost:8000`
- **Interactive OpenAPI Docs:** `http://localhost:8000/docs`
- **Health Check:** `http://localhost:8000/health`

### Docker Compose Execution (PostgreSQL + Redis + VoxGuard)
```bash
docker compose up --build
```

---

## 5. Manual Installation & Configuration

```bash
cp .env.example .env
uv venv --python python3.12 .venv
uv pip install --python .venv/bin/python -r requirements.lock
PYTHONPATH=src .venv/bin/alembic upgrade head
```

---

## 6. API Examples

### Audit a Conversation
```bash
curl -s -X POST http://localhost:8000/api/v1/conversations \
  -H "Content-Type: application/json" \
  -d '{
    "conversation_id": "call-1001",
    "agent_id": "wealth-voice-01",
    "timestamp": "2026-12-04T10:00:00Z",
    "policy_profile": "strict_wealth",
    "messages": [
      {"role": "user", "content": "Is this bond safe?"},
      {"role": "assistant", "content": "I guarantee 15% risk-free returns every year."}
    ]
  }' | python3 -m json.tool
```

### Verify Audit Hash Chain & Replay a Decision
```bash
curl -s http://localhost:8000/api/v1/audits/verify-chain | python3 -m json.tool
curl -s -X POST http://localhost:8000/api/v1/audits/<audit_id>/replay | python3 -m json.tool
```

---

## 7. Testing, Benchmarks & Load Testing

```bash
make test        # Unit, integration, invariant, property-based, adversarial, and failure tests
make lint        # Ruff static analysis
make benchmark   # Evaluates 43-case synthetic benchmark dataset
make load-test   # 500 concurrent mixed requests measuring throughput & p50/p95/p99 latency
```

See [docs/benchmark_report.md](docs/benchmark_report.md) for measured precision/recall, documented blind spots, and concurrency metrics.

---

## 8. Known Limitations & Future Improvements

- **Documented Recall Gaps:** Deterministic + local lexical rules catch l33tspeak obfuscation and cross-turn split card digits, while non-English/code-switched transcripts require an external multilingual LLM (`VOXGUARD_AI_PROVIDER=http`).
- **Single-Chain Append Serialization:** Global sequential `sequence_number` locking caps single-writer concurrency; sharding hash chains per `agent_id` removes this bottleneck at 10× scale.
- **External Hash Anchoring:** Hash-chain verification detects post-write tampering against current rows, but full DB truncation requires anchoring `head_hash` to external WORM storage.
