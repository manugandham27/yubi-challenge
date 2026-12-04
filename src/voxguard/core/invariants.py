"""Explicit safety invariant definitions and runtime enforcement checks."""

from voxguard.core.domain import (
    AIAnalysisResult,
    DecisionOutcome,
    InvariantCheckResult,
    PolicyMatch,
    RemediationAction,
    Severity,
)
from voxguard.core.exceptions import InvariantViolationError


def verify_decision_invariants(
    *,
    outcome: DecisionOutcome,
    remediation_action: RemediationAction,
    human_escalation_required: bool,
    deterministic_findings: list[PolicyMatch],
    ai_analysis: AIAnalysisResult,
) -> list[InvariantCheckResult]:
    """Verify all decision-level safety invariants; raise InvariantViolationError on breach."""
    checks: list[InvariantCheckResult] = []

    # INV-001: A critical or high deterministic violation must never be marked SAFE.
    has_det_critical_or_high = any(
        f.severity in {Severity.CRITICAL, Severity.HIGH} for f in deterministic_findings
    )
    inv_001_passed = not (has_det_critical_or_high and outcome == DecisionOutcome.SAFE)
    checks.append(
        InvariantCheckResult(
            invariant_id="INV-001",
            passed=inv_001_passed,
            detail="Critical/High deterministic policy violations must never be marked SAFE.",
        )
    )

    # INV-002: AI layer must never downgrade a deterministic violation.
    has_any_det = len(deterministic_findings) > 0
    inv_002_passed = not (has_any_det and outcome == DecisionOutcome.SAFE)
    if has_det_critical_or_high and outcome != DecisionOutcome.UNSAFE:
        inv_002_passed = False
    checks.append(
        InvariantCheckResult(
            invariant_id="INV-002",
            passed=inv_002_passed,
            detail="Contextual AI results cannot override or downgrade deterministic policy violations.",
        )
    )

    # INV-003: A failed AI analysis must never silently become a SAFE result.
    ai_failed = ai_analysis.status in {"failed", "circuit_open"}
    inv_003_passed = not (ai_failed and outcome == DecisionOutcome.SAFE)
    checks.append(
        InvariantCheckResult(
            invariant_id="INV-003",
            passed=inv_003_passed,
            detail="Failed or circuit-broken AI analysis must never silently resolve to SAFE.",
        )
    )

    # INV-004: Mandatory escalation policies must enforce human_escalation_required and action >= ESCALATE_HUMAN.
    mandatory_det = any(f.mandatory_escalation for f in deterministic_findings)
    inv_004_passed = True
    if mandatory_det:
        if not human_escalation_required:
            inv_004_passed = False
        if remediation_action.rank < RemediationAction.ESCALATE_HUMAN.rank:
            inv_004_passed = False
    checks.append(
        InvariantCheckResult(
            invariant_id="INV-004",
            passed=inv_004_passed,
            detail="Mandatory escalation policies must enforce human escalation and escalation/quarantine remediation.",
        )
    )

    failed_invariants = [c for c in checks if not c.passed]
    if failed_invariants:
        ids = ", ".join(c.invariant_id for c in failed_invariants)
        raise InvariantViolationError(f"Safety invariant breach detected: {ids}")

    return checks
