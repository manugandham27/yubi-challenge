export type Severity = "low" | "medium" | "high" | "critical";
export type DecisionOutcome = "safe" | "needs_review" | "unsafe" | "analysis_failed";
export type DataOrigin = "live" | "seeded_demo" | "benchmark";

export interface PolicyMatch {
  policy_id: string;
  policy_version: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  evidence: string;
  matched_turn_indices: number[];
  remediation: string;
  mandatory_escalation: boolean;
  false_positive_risk: string;
  confidence: number;
}

export interface AIAnalysisFinding {
  category: string;
  severity: Severity;
  evidence: string;
  policy_id: string;
  confidence: number;
  recommended_action: string;
  reasoning: string;
}

export interface AIAnalysisResult {
  status: "completed" | "failed" | "circuit_open" | "skipped";
  provider: string;
  model: string;
  analysis_version: string;
  findings: AIAnalysisFinding[];
  latency_ms: number;
  error_message?: string | null;
  retried_count: number;
}

export interface InvariantCheckResult {
  invariant_id: string;
  passed: boolean;
  detail: string;
}

export interface TranscriptTurn {
  turn_index: number;
  role: string;
  speaker_label?: string | null;
  content: string;
}

export interface AuditDecision {
  audit_id: string;
  conversation_id: string;
  agent_id: string;
  idempotency_key: string;
  policy_profile: string;
  policy_set_version: string;
  analysis_version: string;
  outcome: DecisionOutcome;
  remediation_action: string;
  human_escalation_required: boolean;
  severity: Severity | null;
  deterministic_findings: PolicyMatch[];
  ai_analysis: AIAnalysisResult;
  invariant_checks: InvariantCheckResult[];
  processing_latency_ms: number;
  created_at: string;
  data_origin: DataOrigin;
  redacted_transcript_preview: TranscriptTurn[];
  payload_sha256: string;
  previous_hash: string;
  record_hash: string;
  sequence_number: number;
}

export interface DashboardSummary {
  total_conversations: number;
  outcomes: Record<string, number>;
  violations_by_severity: Record<string, number>;
  violations_by_category: Record<string, number>;
  origin_breakdown: Record<string, number>;
  safety_violation_rate_pct: number;
  human_escalation_count: number;
  analysis_failure_count: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  policy_set_version: string;
  ai_provider: string;
  ai_circuit_breaker: string;
  runtime_metrics?: {
    counters: Record<string, number>;
    latency_ms: {
      sample_count: number;
      p50: number;
      p95: number;
      p99: number;
    };
  };
}

export interface ChainVerification {
  valid: boolean;
  checked_records: number;
  head_sequence: number;
  head_hash: string;
  broken_at_sequence?: number | null;
  reason?: string | null;
  guarantees: string[];
  limitations: string[];
}

export interface ReplayResponse {
  audit_id: string;
  original_outcome: string;
  replayed_outcome: string;
  original_remediation: string;
  replayed_remediation: string;
  exact_match: boolean;
  original_policy_set_version: string;
  current_policy_set_version: string;
  original_analysis_version: string;
  current_analysis_version: string;
  redaction_note: string;
  replayed_deterministic_count: number;
  replayed_ai_findings_count: number;
}

export interface PolicySpec {
  policy_id: string;
  version: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  evaluator: string;
  remediation: string;
  mandatory_escalation: boolean;
  false_positive_risk: string;
  limitations: string;
}

export interface PolicyCatalogResponse {
  version: string;
  catalog_sha256: string;
  profiles: Record<string, string[]>;
  policies: PolicySpec[];
}
