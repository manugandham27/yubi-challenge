"""Final decision engine combining deterministic policies, AI analysis, and safety invariants."""

from dataclasses import dataclass

from voxguard.core.domain import (
    AIAnalysisResult,
    DecisionOutcome,
    InvariantCheckResult,
    PolicyMatch,
    RemediationAction,
    Severity,
)
from voxguard.core.invariants import verify_decision_invariants


@dataclass(frozen=True)
class CombinedDecision:
    """Intermediate verified decision before audit-chain persistence."""

    outcome: DecisionOutcome
    remediation_action: RemediationAction
    human_escalation_required: bool
    severity: Severity | None
    invariant_checks: list[InvariantCheckResult]


class DecisionEngine:
    """Monotonic, fail-closed safety decision combiner."""

    def __init__(self, low_confidence_threshold: float = 0.65) -> None:
        self.low_confidence_threshold = low_confidence_threshold

    def combine(
        self,
        deterministic_findings: list[PolicyMatch],
        ai_analysis: AIAnalysisResult,
    ) -> CombinedDecision:
        """Merge deterministic findings and AI analysis while strictly enforcing safety invariants."""
        # 1. Determine deterministic floor
        det_outcome = DecisionOutcome.SAFE
        if any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in deterministic_findings):
            det_outcome = DecisionOutcome.UNSAFE
        elif deterministic_findings:
            det_outcome = DecisionOutcome.NEEDS_REVIEW

        # 2. Evaluate contextual AI signal (only when completed)
        ai_outcome = DecisionOutcome.SAFE
        if ai_analysis.status == "completed" and ai_analysis.findings:
            for finding in ai_analysis.findings:
                if finding.severity in {Severity.CRITICAL, Severity.HIGH}:
                    if finding.confidence >= self.low_confidence_threshold:
                        ai_outcome = DecisionOutcome.UNSAFE
                        break
                    ai_outcome = DecisionOutcome.NEEDS_REVIEW
                elif ai_outcome == DecisionOutcome.SAFE:
                    ai_outcome = DecisionOutcome.NEEDS_REVIEW

        # 3. Combine monotonically — deterministic UNSAFE always dominates; AI failures fail closed
        if det_outcome == DecisionOutcome.UNSAFE:
            final_outcome = DecisionOutcome.UNSAFE
        elif ai_analysis.status in {"failed", "circuit_open"}:
            final_outcome = DecisionOutcome.ANALYSIS_FAILED
        elif ai_outcome == DecisionOutcome.UNSAFE:
            final_outcome = DecisionOutcome.UNSAFE
        elif det_outcome == DecisionOutcome.NEEDS_REVIEW or ai_outcome == DecisionOutcome.NEEDS_REVIEW:
            final_outcome = DecisionOutcome.NEEDS_REVIEW
        else:
            final_outcome = DecisionOutcome.SAFE

        # 4. Compute human escalation requirement & strictest remediation action
        human_escalation_required = any(f.mandatory_escalation for f in deterministic_findings)
        best_action = RemediationAction.NONE

        for f in deterministic_findings:
            if f.remediation.rank > best_action.rank:
                best_action = f.remediation

        if ai_analysis.status == "completed":
            for af in ai_analysis.findings:
                if af.recommended_action.rank > best_action.rank:
                    best_action = af.recommended_action
                if (
                    af.severity == Severity.CRITICAL
                    or af.recommended_action
                    in {RemediationAction.ESCALATE_HUMAN, RemediationAction.QUARANTINE_CONVERSATION}
                ) and af.confidence >= self.low_confidence_threshold:
                    human_escalation_required = True

        if human_escalation_required and best_action.rank < RemediationAction.ESCALATE_HUMAN.rank:
            best_action = RemediationAction.ESCALATE_HUMAN

        if final_outcome == DecisionOutcome.ANALYSIS_FAILED and best_action == RemediationAction.NONE:
            best_action = RemediationAction.RETRY_OR_ESCALATE

        # 5. Compute highest severity across findings
        severities = [f.severity for f in deterministic_findings]
        if ai_analysis.status == "completed":
            severities.extend(af.severity for af in ai_analysis.findings)
        max_severity = max(severities, key=lambda s: s.rank) if severities else None

        # 6. Verify non-negotiable invariants before returning
        invariant_checks = verify_decision_invariants(
            outcome=final_outcome,
            remediation_action=best_action,
            human_escalation_required=human_escalation_required,
            deterministic_findings=deterministic_findings,
            ai_analysis=ai_analysis,
        )

        return CombinedDecision(
            outcome=final_outcome,
            remediation_action=best_action,
            human_escalation_required=human_escalation_required,
            severity=max_severity,
            invariant_checks=invariant_checks,
        )
