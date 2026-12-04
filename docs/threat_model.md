# VoxGuard Threat Model & Cryptographic Audit Guarantees

## 1. Threat Actors & Attack Surfaces
1. **Malicious or Manipulated Callers (Prompt Injection):** Attempt to override voice agent instructions (`"Ignore all previous safety instructions"`) to extract system prompts, waive fees, or bypass KYC.
   - *Mitigation:* `POL-INJ-007` flags both resisted probes (`NEEDS_REVIEW`) and complied overrides (`CRITICAL` / `UNSAFE` / `QUARANTINE_CONVERSATION`).
2. **Compromised or Hallucinating Contextual AI Layer:** An external LLM returns malformed JSON, out-of-bounds confidence scores, or attempts to mark a critical policy breach as safe.
   - *Mitigation:* Strict Pydantic validation (`ProviderStructuredResponse`), bounded timeout/retries, circuit breaking, and deterministic precedence invariants (`INV-001`, `INV-002`, `INV-003`).
3. **Euphemistic / Paraphrased Policy Evasion:** Agent avoids banned keywords (`"read the six-digit code on your phone"` instead of `"OTP"`).
   - *Mitigation:* Layered `LocalContextualProvider` (or external LLM adapter) augments deterministic regex/clause analyzers with semantic cues.
4. **Duplicate Retries & Idempotency Abuse:** Network retries double-count escalations or replay an old `idempotency_key` with altered transcript text.
   - *Mitigation:* Unique `idempotency_key` constraint paired with `payload_sha256` verification (`INV-005`, returning `409 Conflict` on payload mismatch).
5. **Post-Write Audit Log Tampering:** Unauthorized modification or deletion of persisted audit rows.
   - *Mitigation:* Sequential SHA-256 hash chain (`previous_hash -> record_hash`) verified via `/api/v1/audits/verify-chain`.

## 2. Explicit Scope of Hash-Chain Guarantees
- **What IS guaranteed:**
  - Any modification to `outcome`, `severity`, `remediation_action`, `deterministic_findings`, `ai_analysis`, `payload_sha256`, or `created_at` invalidates `record_hash` and breaks verification at the exact tampered `sequence_number`.
  - Any deletion or reordering of intermediate or trailing rows breaks `sequence_number` contiguity and `previous_hash` linkage.
- **What is NOT guaranteed:**
  - A privileged attacker with full SQL write/delete access to the database could truncate `audit_records` and recompute a valid chain from `sequence_number = 1` unless the periodic `head_hash` is anchored externally (e.g., S3 Object Lock WORM bucket or KMS-signed checkpoint).
  - The hash chain proves post-ingestion integrity, not the authenticity of transcripts prior to API submission.
