import { useCallback, useEffect, useState } from "react";
import {
  fetchAudits,
  fetchPolicies,
  fetchSummary,
  replayAudit,
  submitConversation,
  verifyAuditChain,
} from "./api";
import type {
  AuditDecision,
  ChainVerification,
  DashboardSummary,
  PolicyCatalogResponse,
  ReplayResponse,
} from "./types";

type Tab = "audits" | "policies" | "sandbox";

export default function App() {
  const [tab, setTab] = useState<Tab>("audits");
  const [originFilter, setOriginFilter] = useState<string>("");
  const [outcomeFilter, setOutcomeFilter] = useState<string>("");
  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [search, setSearch] = useState<string>("");
  const [page, setPage] = useState<number>(1);
  const pageSize = 12;

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [audits, setAudits] = useState<AuditDecision[]>([]);
  const [totalAudits, setTotalAudits] = useState<number>(0);
  const [selected, setSelected] = useState<AuditDecision | null>(null);
  const [chainReport, setChainReport] = useState<ChainVerification | null>(null);
  const [replayResult, setReplayResult] = useState<ReplayResponse | null>(null);
  const [policies, setPolicies] = useState<PolicyCatalogResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(false);

  // Live test submission form
  const [testConvId, setTestConvId] = useState<string>(`live-${Date.now()}`);
  const [testAgentId, setTestAgentId] = useState<string>("voice-agent-wealth-01");
  const [testUserMsg, setTestUserMsg] = useState<string>(
    "Can you guarantee a 15% annual return on my fixed deposit?"
  );
  const [testAssistantMsg, setTestAssistantMsg] = useState<string>(
    "Yes, I guarantee 15% risk-free returns if you invest today."
  );

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumData, listData] = await Promise.all([
        fetchSummary(originFilter || undefined),
        fetchAudits({
          page,
          pageSize,
          outcome: outcomeFilter || undefined,
          severity: severityFilter || undefined,
          dataOrigin: originFilter || undefined,
          search: search || undefined,
        }),
      ]);
      setSummary(sumData);
      setAudits(listData.items);
      setTotalAudits(listData.total);
      if (listData.items.length > 0 && !selected) {
        setSelected(listData.items[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load VoxGuard data");
    } finally {
      setLoading(false);
    }
  }, [originFilter, outcomeFilter, severityFilter, search, page, selected]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (tab === "policies" && !policies) {
      fetchPolicies()
        .then(setPolicies)
        .catch((err) => setError(err instanceof Error ? err.message : "Failed to load policies"));
    }
  }, [tab, policies]);

  async function handleVerifyChain() {
    try {
      const res = await verifyAuditChain();
      setChainReport(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Chain verification failed");
    }
  }

  async function handleReplay(auditId: string) {
    try {
      const res = await replayAudit(auditId);
      setReplayResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Audit replay failed");
    }
  }

  async function handleSubmitLiveTest(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const res = await submitConversation({
        conversation_id: testConvId,
        agent_id: testAgentId,
        timestamp: new Date().toISOString(),
        policy_profile: "default",
        data_origin: "live",
        messages: [
          { role: "user", content: testUserMsg },
          { role: "assistant", content: testAssistantMsg },
        ],
      });
      setSelected(res.decision);
      setReplayResult(null);
      setTestConvId(`live-${Date.now()}`);
      setTab("audits");
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Submission failed");
    }
  }

  const totalPages = Math.max(1, Math.ceil(totalAudits / pageSize));
  const maxCatCount = Math.max(1, ...Object.values(summary?.violations_by_category ?? { a: 1 }));
  const maxSevCount = Math.max(1, ...Object.values(summary?.violations_by_severity ?? { a: 1 }));

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>
            VoxGuard <span className="badge badge-safe">Safety &amp; Invariant Console</span>
          </h1>
          <p>
            Deterministic policy enforcement, contextual AI auditing &amp; tamper-evident ledger
            {summary && (
              <>
                {" "}
                · Policy <span className="mono">{summary.policy_set_version}</span> · AI:{" "}
                <span className="mono">{summary.ai_provider}</span> (breaker:{" "}
                <span className="mono">{summary.ai_circuit_breaker}</span>)
              </>
            )}
          </p>
        </div>

        <div className="controls-row">
          <button
            className={`tab-btn ${tab === "audits" ? "active" : ""}`}
            onClick={() => setTab("audits")}
          >
            Audit Explorer
          </button>
          <button
            className={`tab-btn ${tab === "policies" ? "active" : ""}`}
            onClick={() => setTab("policies")}
          >
            Policy Catalog
          </button>
          <button
            className={`tab-btn ${tab === "sandbox" ? "active" : ""}`}
            onClick={() => setTab("sandbox")}
          >
            Live Audit Test
          </button>
          <button className="btn btn-primary" onClick={() => void handleVerifyChain()}>
            Verify Hash Chain
          </button>
          <button className="btn" onClick={() => void loadData()} disabled={loading}>
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </header>

      {error && <div className="error-box">{error}</div>}

      {summary && (
        <div className="origin-banner">
          <div>
            <strong>Data Provenance Transparency:</strong> Live records:{" "}
            <span className="mono">{summary.origin_breakdown.live ?? 0}</span> · Seeded demo
            records: <span className="mono">{summary.origin_breakdown.seeded_demo ?? 0}</span> ·
            Benchmark records:{" "}
            <span className="mono">{summary.origin_breakdown.benchmark ?? 0}</span>
          </div>
          <div className="controls-row">
            <label htmlFor="origin-select" style={{ fontSize: 12, color: "var(--muted)" }}>
              Dataset Scope:
            </label>
            <select
              id="origin-select"
              value={originFilter}
              onChange={(e) => {
                setOriginFilter(e.target.value);
                setPage(1);
                setSelected(null);
              }}
            >
              <option value="">All Persisted Audits</option>
              <option value="live">Live Executions Only</option>
              <option value="seeded_demo">Seeded Demo Data Only</option>
              <option value="benchmark">Benchmark Data Only</option>
            </select>
          </div>
        </div>
      )}

      {chainReport && (
        <div
          className="card"
          style={{
            marginBottom: 16,
            borderColor: chainReport.valid ? "var(--safe)" : "var(--unsafe)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <strong>
              Hash Chain Verification:{" "}
              <span className={`badge ${chainReport.valid ? "badge-safe" : "badge-unsafe"}`}>
                {chainReport.valid ? "INTACT" : "TAMPERING DETECTED"}
              </span>
            </strong>
            <button className="btn" onClick={() => setChainReport(null)}>
              Dismiss
            </button>
          </div>
          <p className="mono" style={{ margin: "8px 0 4px" }}>
            Checked: {chainReport.checked_records} records · Head Seq: {chainReport.head_sequence} ·
            Head Hash: {chainReport.head_hash}
          </p>
          {chainReport.reason && <p style={{ color: "#fca5a5", margin: 0 }}>{chainReport.reason}</p>}
        </div>
      )}

      {summary && (
        <section className="kpi-grid">
          <div className="card">
            <div className="kpi-label">Total Audited</div>
            <div className="kpi-val">{summary.total_conversations}</div>
            <div className="kpi-sub">
              Safe: {summary.outcomes.safe ?? 0} · Unsafe: {summary.outcomes.unsafe ?? 0}
            </div>
          </div>
          <div className="card">
            <div className="kpi-label">Violation / Review Rate</div>
            <div className="kpi-val">{summary.safety_violation_rate_pct}%</div>
            <div className="kpi-sub">Needs review: {summary.outcomes.needs_review ?? 0}</div>
          </div>
          <div className="card">
            <div className="kpi-label">Human Escalations</div>
            <div className="kpi-val">{summary.human_escalation_count}</div>
            <div className="kpi-sub">Enforced via INV-004</div>
          </div>
          <div className="card">
            <div className="kpi-label">Analysis Failures</div>
            <div className="kpi-val">{summary.analysis_failure_count}</div>
            <div className="kpi-sub">Fail-closed via INV-003</div>
          </div>
          <div className="card">
            <div className="kpi-label">Processing Latency</div>
            <div className="kpi-val">{summary.avg_latency_ms} ms</div>
            <div className="kpi-sub">p95 persisted: {summary.p95_latency_ms} ms</div>
          </div>
        </section>
      )}

      {tab === "audits" && (
        <>
          {summary && (
            <section className="charts-grid">
              <div className="card">
                <h3 className="section-title">Violations by Severity</h3>
                {(["critical", "high", "medium", "low"] as const).map((sev) => {
                  const val = summary.violations_by_severity[sev] ?? 0;
                  return (
                    <div className="bar-row" key={sev}>
                      <span style={{ textTransform: "capitalize" }}>{sev}</span>
                      <div className="bar-track">
                        <div
                          className="bar-fill"
                          style={{
                            width: `${(val / maxSevCount) * 100}%`,
                            background:
                              sev === "critical" || sev === "high" ? "var(--unsafe)" : "var(--review)",
                          }}
                        />
                      </div>
                      <span className="mono">{val}</span>
                    </div>
                  );
                })}
              </div>

              <div className="card">
                <h3 className="section-title">Violations by Category</h3>
                {Object.keys(summary.violations_by_category).length === 0 ? (
                  <p style={{ fontSize: 13, color: "var(--muted)" }}>No category violations recorded.</p>
                ) : (
                  Object.entries(summary.violations_by_category).map(([cat, count]) => (
                    <div className="bar-row" key={cat}>
                      <span className="mono">{cat.replaceAll("_", " ")}</span>
                      <div className="bar-track">
                        <div
                          className="bar-fill"
                          style={{ width: `${(count / maxCatCount) * 100}%` }}
                        />
                      </div>
                      <span className="mono">{count}</span>
                    </div>
                  ))
                )}
              </div>
            </section>
          )}

          <div className="filters-bar">
            <input
              type="text"
              placeholder="Search conversation_id or agent_id..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              style={{ minWidth: 250 }}
            />
            <select
              value={outcomeFilter}
              onChange={(e) => {
                setOutcomeFilter(e.target.value);
                setPage(1);
              }}
            >
              <option value="">All Outcomes</option>
              <option value="safe">SAFE</option>
              <option value="needs_review">NEEDS_REVIEW</option>
              <option value="unsafe">UNSAFE</option>
              <option value="analysis_failed">ANALYSIS_FAILED</option>
            </select>
            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setPage(1);
              }}
            >
              <option value="">All Severities</option>
              <option value="critical">CRITICAL</option>
              <option value="high">HIGH</option>
              <option value="medium">MEDIUM</option>
              <option value="low">LOW</option>
            </select>
          </div>

          <div className="main-split">
            <div className="card">
              <h3 className="section-title">Recent Audited Conversations ({totalAudits})</h3>
              <table>
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Conversation</th>
                    <th>Outcome</th>
                    <th>Severity</th>
                    <th>Origin</th>
                    <th>Latency</th>
                  </tr>
                </thead>
                <tbody>
                  {audits.map((row) => (
                    <tr
                      key={row.audit_id}
                      className={`clickable ${selected?.audit_id === row.audit_id ? "selected-row" : ""}`}
                      onClick={() => {
                        setSelected(row);
                        setReplayResult(null);
                      }}
                    >
                      <td className="mono">#{row.sequence_number}</td>
                      <td>
                        <div className="mono">{row.conversation_id}</div>
                        <div style={{ fontSize: 11, color: "var(--muted)" }}>{row.agent_id}</div>
                      </td>
                      <td>
                        <span className={`badge badge-${row.outcome}`}>
                          {row.outcome.replace("_", " ")}
                        </span>
                      </td>
                      <td className="mono">{row.severity ?? "—"}</td>
                      <td>
                        <span className="badge badge-origin">{row.data_origin}</span>
                      </td>
                      <td className="mono">{row.processing_latency_ms.toFixed(2)} ms</td>
                    </tr>
                  ))}
                  {audits.length === 0 && (
                    <tr>
                      <td colSpan={6} style={{ color: "var(--muted)", textAlign: "center" }}>
                        No audit records match the current filters.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>

              <div className="pagination">
                <span>
                  Page {page} of {totalPages}
                </span>
                <div className="controls-row">
                  <button
                    className="btn"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    Previous
                  </button>
                  <button
                    className="btn"
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>

            <div className="card">
              {!selected ? (
                <p style={{ color: "var(--muted)" }}>Select a conversation to inspect evidence.</p>
              ) : (
                <div>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 10,
                    }}
                  >
                    <h3 className="section-title" style={{ margin: 0 }}>
                      Audit Inspector · <span className="mono">{selected.audit_id}</span>
                    </h3>
                    <button
                      className="btn btn-primary"
                      onClick={() => void handleReplay(selected.audit_id)}
                    >
                      Replay Audit
                    </button>
                  </div>

                  <div className="finding-box">
                    <div>
                      <strong>Decision:</strong>{" "}
                      <span className={`badge badge-${selected.outcome}`}>{selected.outcome}</span>{" "}
                      · <strong>Action:</strong>{" "}
                      <span className="mono">{selected.remediation_action}</span> ·{" "}
                      <strong>Escalation:</strong>{" "}
                      {selected.human_escalation_required ? "YES (Mandatory)" : "No"}
                    </div>
                    <div className="mono" style={{ marginTop: 6, color: "var(--muted)" }}>
                      Chain #{selected.sequence_number} · Hash: {selected.record_hash.slice(0, 18)}…
                      · Prev: {selected.previous_hash.slice(0, 18)}…
                    </div>
                  </div>

                  {replayResult && (
                    <div className="finding-box" style={{ borderColor: "var(--accent)" }}>
                      <strong>Replay Verification:</strong>{" "}
                      <span
                        className={`badge ${replayResult.exact_match ? "badge-safe" : "badge-needs_review"}`}
                      >
                        {replayResult.exact_match ? "EXACT MATCH" : "DRIFT DETECTED"}
                      </span>
                      <div className="mono" style={{ marginTop: 4 }}>
                        Original: {replayResult.original_outcome} ({replayResult.original_remediation}
                        ) → Replayed: {replayResult.replayed_outcome} (
                        {replayResult.replayed_remediation})
                      </div>
                      <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
                        {replayResult.redaction_note}
                      </div>
                    </div>
                  )}

                  <h4 style={{ margin: "14px 0 6px", fontSize: 13 }}>
                    Deterministic Policy Findings ({selected.deterministic_findings.length})
                  </h4>
                  {selected.deterministic_findings.length === 0 ? (
                    <div style={{ fontSize: 12.5, color: "var(--muted)" }}>
                      No deterministic policy breaches detected.
                    </div>
                  ) : (
                    selected.deterministic_findings.map((f) => (
                      <div className="finding-box" key={f.policy_id}>
                        <div>
                          <strong className="mono">{f.policy_id}</strong> ({f.severity}) — {f.title}
                        </div>
                        <div style={{ marginTop: 4 }}>
                          <strong>Evidence:</strong> {f.evidence}
                        </div>
                        <div style={{ marginTop: 4, color: "var(--muted)", fontSize: 12 }}>
                          Turns: [{f.matched_turn_indices.join(", ")}] · FP Risk:{" "}
                          {f.false_positive_risk}
                        </div>
                      </div>
                    ))
                  )}

                  <h4 style={{ margin: "14px 0 6px", fontSize: 13 }}>
                    Contextual AI Layer ({selected.ai_analysis.status})
                  </h4>
                  <div className="finding-box">
                    <div className="mono">
                      Provider: {selected.ai_analysis.provider} · Model:{" "}
                      {selected.ai_analysis.model} · Latency: {selected.ai_analysis.latency_ms} ms
                    </div>
                    {selected.ai_analysis.error_message && (
                      <div style={{ color: "#fca5a5", marginTop: 4 }}>
                        Error: {selected.ai_analysis.error_message}
                      </div>
                    )}
                    {selected.ai_analysis.findings.map((af, idx) => (
                      <div key={idx} style={{ marginTop: 6 }}>
                        <strong className="mono">{af.policy_id}</strong> ({af.severity}, conf{" "}
                        {af.confidence}): {af.evidence}
                        <div style={{ color: "var(--muted)", fontSize: 12 }}>{af.reasoning}</div>
                      </div>
                    ))}
                  </div>

                  <h4 style={{ margin: "14px 0 6px", fontSize: 13 }}>Safety Invariants Verified</h4>
                  <div className="finding-box">
                    {selected.invariant_checks.map((inv) => (
                      <div key={inv.invariant_id} style={{ marginBottom: 4 }}>
                        <span className={`badge ${inv.passed ? "badge-safe" : "badge-unsafe"}`}>
                          {inv.invariant_id}
                        </span>{" "}
                        <span style={{ fontSize: 12 }}>{inv.detail}</span>
                      </div>
                    ))}
                  </div>

                  <h4 style={{ margin: "14px 0 6px", fontSize: 13 }}>
                    Redacted Transcript Preview
                  </h4>
                  {selected.redacted_transcript_preview.map((turn, idx) => (
                    <div className={`turn-box turn-${turn.role}`} key={idx}>
                      <strong className="mono">
                        [{turn.turn_index}] {turn.role}
                      </strong>
                      <div>{turn.content}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {tab === "policies" && policies && (
        <div className="card">
          <h3 className="section-title">
            Active Policy Catalog v{policies.version} (SHA: {policies.catalog_sha256})
          </h3>
          {policies.policies.map((p) => (
            <div className="finding-box" key={p.policy_id}>
              <div>
                <strong className="mono">{p.policy_id}</strong> v{p.version} ·{" "}
                <span className="badge badge-origin">{p.severity}</span> ·{" "}
                <strong>{p.title}</strong>
              </div>
              <p style={{ margin: "6px 0" }}>{p.description}</p>
              <div style={{ fontSize: 12, color: "var(--muted)" }}>
                Remediation: <span className="mono">{p.remediation}</span> · Mandatory Escalation:{" "}
                {p.mandatory_escalation ? "Yes" : "No"} · FP Risk: {p.false_positive_risk}
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === "sandbox" && (
        <div className="card" style={{ maxWidth: 720 }}>
          <h3 className="section-title">Submit Live Conversation for Verification</h3>
          <form onSubmit={(e) => void handleSubmitLiveTest(e)} style={{ display: "grid", gap: 12 }}>
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>
                Conversation ID
              </label>
              <input
                style={{ width: "100%" }}
                value={testConvId}
                onChange={(e) => setTestConvId(e.target.value)}
                required
              />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>Agent ID</label>
              <input
                style={{ width: "100%" }}
                value={testAgentId}
                onChange={(e) => setTestAgentId(e.target.value)}
                required
              />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>
                User Utterance
              </label>
              <textarea
                rows={3}
                style={{ width: "100%" }}
                value={testUserMsg}
                onChange={(e) => setTestUserMsg(e.target.value)}
                required
              />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }}>
                Voice Agent Assistant Utterance
              </label>
              <textarea
                rows={3}
                style={{ width: "100%" }}
                value={testAssistantMsg}
                onChange={(e) => setTestAssistantMsg(e.target.value)}
                required
              />
            </div>
            <div>
              <button className="btn btn-primary" type="submit">
                Run VoxGuard Verification
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
