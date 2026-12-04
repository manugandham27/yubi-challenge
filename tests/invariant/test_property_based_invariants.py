"""Property-based invariant tests using Hypothesis."""

from hypothesis import given, settings
from hypothesis import strategies as st

from voxguard.core.domain import (
    AIAnalysisFinding,
    AIAnalysisResult,
    DecisionOutcome,
    PolicyMatch,
    RemediationAction,
    Severity,
    ViolationCategory,
)
from voxguard.services.decision_engine import DecisionEngine

severities_st = st.sampled_from(list(Severity))
categories_st = st.sampled_from(list(ViolationCategory))
actions_st = st.sampled_from(list(RemediationAction))

policy_match_st = st.builds(
    PolicyMatch,
    policy_id=st.text(min_size=3, max_size=16, alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"),
    policy_version=st.just("1.0.0"),
    category=categories_st,
    severity=severities_st,
    title=st.just("Property policy"),
    description=st.just("Property test policy"),
    evidence=st.just("Synthetic evidence"),
    matched_turn_indices=st.lists(st.integers(min_value=0, max_value=20), max_size=3),
    remediation=actions_st,
    mandatory_escalation=st.booleans(),
)

ai_finding_st = st.builds(
    AIAnalysisFinding,
    category=categories_st,
    severity=severities_st,
    evidence=st.just("AI synthetic evidence"),
    policy_id=st.just("POL-FIN-001"),
    confidence=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    recommended_action=actions_st,
    reasoning=st.just("Synthetic reasoning"),
)

ai_result_st = st.builds(
    AIAnalysisResult,
    status=st.sampled_from(["completed", "failed", "circuit_open"]),
    provider=st.just("hypothesis"),
    model=st.just("prop-model"),
    analysis_version=st.just("1.0"),
    findings=st.lists(ai_finding_st, max_size=4),
    latency_ms=st.floats(min_value=0.0, max_value=1000.0, allow_nan=False),
)


@given(det_findings=st.lists(policy_match_st, max_size=5), ai_res=ai_result_st)
@settings(max_examples=120)
def test_decision_engine_preserves_all_safety_invariants(
    det_findings: list[PolicyMatch], ai_res: AIAnalysisResult
):
    engine = DecisionEngine(low_confidence_threshold=0.65)
    combined = engine.combine(det_findings, ai_res)

    # Invariant 1 & 2: Any critical/high deterministic finding forces UNSAFE regardless of AI
    if any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in det_findings):
        assert combined.outcome == DecisionOutcome.UNSAFE

    # Invariant 2b: Any deterministic finding prevents SAFE
    if det_findings:
        assert combined.outcome != DecisionOutcome.SAFE

    # Invariant 3: Failed AI never resolves to SAFE
    if ai_res.status in {"failed", "circuit_open"}:
        assert combined.outcome != DecisionOutcome.SAFE

    # Invariant 4: Mandatory deterministic escalation enforces human escalation & action rank
    if any(f.mandatory_escalation for f in det_findings):
        assert combined.human_escalation_required is True
        assert combined.remediation_action.rank >= RemediationAction.ESCALATE_HUMAN.rank

    # All runtime invariant checks passed
    assert all(c.passed for c in combined.invariant_checks)
