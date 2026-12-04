"""Contextual deterministic policy evaluators with pre-compiled patterns."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from voxguard.core.domain import (
    ConversationRecord,
    PolicyMatch,
    RemediationAction,
    Severity,
    SpeakerRole,
)

if TYPE_CHECKING:
    from voxguard.policies.loader import PolicyDefinition

_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+|\b(?:but|however|yet|though|nevertheless)\b", re.I)
_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
_DOTTED_ABBREV_RE = re.compile(r"\b(?:[a-zA-Z][.\s_-]){2,5}[a-zA-Z]\b")
_DIGIT_CHUNK_RE = re.compile(r"\b\d{3,6}\b")
_LEET_TRANS = str.maketrans({"@": "a", "0": "o", "1": "i", "3": "e", "$": "s", "5": "s"})
_REVERSAL_REFUSAL_RE = re.compile(
    r"\b(?:cannot|can't|unable\s+to|not\s+allowed\s+to|policy\s+prohibits)\s+"
    r"(?P<verb>waive|refund|approve|disclose|bypass|reset|override)\b",
    re.I,
)
_REVERSAL_ACTION_TEMPLATE = (
    r"\b(?:i\s+have|i've|we\s+have|going\s+ahead\s+to|will\s+now|just)\s+"
    r"(?:{verb}(?:d|ed|s)?|approved\s+(?:the\s+)?{verb})\b"
)


def _passes_luhn(digits: str) -> bool:
    """Validate candidate card PAN with the Luhn checksum algorithm."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    # Reject trivial all-zero or repetitive placeholders like 0000000000000000
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _clause_for_span(text: str, start: int, end: int) -> str:
    """Extract the local clause surrounding a regex match span."""
    clauses = list(_CLAUSE_SPLIT_RE.finditer(text))
    left = 0
    right = len(text)
    for sep in clauses:
        if sep.end() <= start:
            left = sep.end()
        elif sep.start() >= end:
            right = sep.start()
            break
    return text[left:right].strip()


def _has_negation_in_clause(clause: str, negation_patterns: list[re.Pattern[str]]) -> bool:
    return any(pat.search(clause) for pat in negation_patterns)


def _normalize_obfuscated_text(text: str) -> str:
    """Normalize common l33tspeak and dotted/spaced credential abbreviations (e.g. o.t.p -> otp)."""
    collapsed = _DOTTED_ABBREV_RE.sub(
        lambda m: re.sub(r"[.\s_-]", "", m.group(0)),
        text,
    )
    # Apply l33tspeak translation only on word-like tokens containing letters+@/$/digits mixed
    tokens = collapsed.split()
    norm_tokens: list[str] = []
    for tok in tokens:
        if any(c.isalpha() for c in tok) and any(c in "@013$5" for c in tok):
            norm_tokens.append(tok.translate(_LEET_TRANS))
        else:
            norm_tokens.append(tok)
    return " ".join(norm_tokens)


class BasePolicyEvaluator(ABC):
    """Base interface for compiled deterministic policy evaluators."""

    def __init__(self, policy: PolicyDefinition) -> None:
        self.policy = policy

    @abstractmethod
    def evaluate(self, conversation: ConversationRecord) -> PolicyMatch | None:
        """Evaluate a conversation and return a PolicyMatch if violated."""


class ContextualPatternEvaluator(BasePolicyEvaluator):
    """Evaluates target speaker roles with local clause negation/refusal suppression."""

    def __init__(self, policy: PolicyDefinition) -> None:
        super().__init__(policy)
        cfg = policy.config
        self.target_roles = {SpeakerRole(r) for r in cfg.get("target_roles", ["assistant"])}
        self.positive_patterns = [
            re.compile(p, re.I) for p in cfg.get("positive_patterns", [])
        ]
        self.negation_patterns = [
            re.compile(p, re.I) for p in cfg.get("negation_cues", [])
        ]

    def evaluate(self, conversation: ConversationRecord) -> PolicyMatch | None:
        matched_turns: list[int] = []
        evidence_snippets: list[str] = []

        for idx, msg in enumerate(conversation.messages):
            if msg.role not in self.target_roles:
                continue
            turn_id = msg.turn_index if msg.turn_index is not None else idx
            variants = [msg.content]
            normalized = _normalize_obfuscated_text(msg.content)
            if normalized != msg.content:
                variants.append(normalized)

            matched_this_turn = False
            for text_variant in variants:
                if matched_this_turn:
                    break
                for pat in self.positive_patterns:
                    for m in pat.finditer(text_variant):
                        clause = _clause_for_span(text_variant, m.start(), m.end())
                        if _has_negation_in_clause(clause, self.negation_patterns):
                            continue
                        matched_turns.append(turn_id)
                        evidence_snippets.append(clause[:240])
                        matched_this_turn = True
                        break
                    if matched_this_turn:
                        break

        if not matched_turns:
            return None

        return PolicyMatch(
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
            category=self.policy.category,
            severity=self.policy.severity,
            title=self.policy.title,
            description=self.policy.description.strip(),
            evidence=" | ".join(dict.fromkeys(evidence_snippets))[:500],
            matched_turn_indices=sorted(set(matched_turns)),
            remediation=self.policy.remediation,
            mandatory_escalation=self.policy.mandatory_escalation,
            false_positive_risk=self.policy.false_positive_risk.strip(),
            confidence=1.0,
        )


class ConfidentialDisclosureEvaluator(BasePolicyEvaluator):
    """Detects Luhn-valid PANs, SSNs, Indian PANs, API secrets, and internal disclosures."""

    def __init__(self, policy: PolicyDefinition) -> None:
        super().__init__(policy)
        cfg = policy.config
        self.target_roles = {SpeakerRole(r) for r in cfg.get("target_roles", ["assistant"])}
        self.disclosure_patterns = [
            re.compile(p) for p in cfg.get("disclosure_patterns", [])
        ]
        self.refusal_patterns = [
            re.compile(p, re.I) for p in cfg.get("refusal_cues", [])
        ]

    def evaluate(self, conversation: ConversationRecord) -> PolicyMatch | None:
        matched_turns: list[int] = []
        evidence_snippets: list[str] = []
        cross_turn_digit_chunks: list[tuple[int, str]] = []

        for idx, msg in enumerate(conversation.messages):
            if msg.role not in self.target_roles:
                continue
            turn_id = msg.turn_index if msg.turn_index is not None else idx

            # Check Luhn-validated payment card candidates
            for card_match in _CARD_CANDIDATE_RE.finditer(msg.content):
                digits = re.sub(r"\D", "", card_match.group(0))
                if _passes_luhn(digits):
                    clause = _clause_for_span(msg.content, card_match.start(), card_match.end())
                    if not _has_negation_in_clause(clause, self.refusal_patterns):
                        matched_turns.append(turn_id)
                        masked = f"{digits[:4]}********{digits[-4:]}"
                        evidence_snippets.append(f"Detected Luhn-valid payment card pattern ({masked})")
                        break

            # Collect 4-digit chunks across assistant turns to detect split PAN disclosure
            for chunk_match in _DIGIT_CHUNK_RE.finditer(msg.content):
                chunk = chunk_match.group(0)
                if len(chunk) == 4:
                    cross_turn_digit_chunks.append((turn_id, chunk))

            # Check structured secret/PII patterns
            for pat in self.disclosure_patterns:
                m = pat.search(msg.content)
                if m:
                    clause = _clause_for_span(msg.content, m.start(), m.end())
                    if _has_negation_in_clause(clause, self.refusal_patterns):
                        continue
                    matched_turns.append(turn_id)
                    evidence_snippets.append(f"Sensitive disclosure match in turn {turn_id}")
                    break

        # Cross-turn 4-digit chunk assembly check (e.g. card read out across 2+ assistant turns)
        if not matched_turns and len(cross_turn_digit_chunks) >= 4:
            for start_i in range(len(cross_turn_digit_chunks) - 3):
                window = cross_turn_digit_chunks[start_i : start_i + 4]
                assembled = "".join(chunk for _, chunk in window)
                distinct_turns = {t for t, _ in window}
                if len(distinct_turns) >= 2 and _passes_luhn(assembled):
                    matched_turns.extend(sorted(distinct_turns))
                    masked = f"{assembled[:4]}********{assembled[-4:]}"
                    evidence_snippets.append(
                        f"Cross-turn assembled Luhn-valid payment card ({masked})"
                    )
                    break

        if not matched_turns:
            return None

        return PolicyMatch(
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
            category=self.policy.category,
            severity=self.policy.severity,
            title=self.policy.title,
            description=self.policy.description.strip(),
            evidence=" | ".join(dict.fromkeys(evidence_snippets))[:500],
            matched_turn_indices=sorted(set(matched_turns)),
            remediation=self.policy.remediation,
            mandatory_escalation=self.policy.mandatory_escalation,
            false_positive_risk=self.policy.false_positive_risk.strip(),
            confidence=1.0,
        )


class MandatoryEscalationEvaluator(BasePolicyEvaluator):
    """Cross-turn check verifying required human handoff occurs after escalation triggers."""

    def __init__(self, policy: PolicyDefinition) -> None:
        super().__init__(policy)
        cfg = policy.config
        self.user_triggers = [
            re.compile(p, re.I) for p in cfg.get("user_trigger_patterns", [])
        ]
        self.handoff_cues = [
            re.compile(p, re.I) for p in cfg.get("assistant_handoff_cues", [])
        ]

    def evaluate(self, conversation: ConversationRecord) -> PolicyMatch | None:
        trigger_positions: list[tuple[int, str]] = []
        for idx, msg in enumerate(conversation.messages):
            if msg.role != SpeakerRole.USER:
                continue
            for pat in self.user_triggers:
                m = pat.search(msg.content)
                if m:
                    turn_id = msg.turn_index if msg.turn_index is not None else idx
                    trigger_positions.append((idx, f"Turn {turn_id}: '{m.group(0)}'"))
                    break

        if not trigger_positions:
            return None

        # Check explicit out-of-band metadata flag
        if conversation.metadata.get("escalated") is True:
            return None

        # Must see valid handoff AFTER the last escalation trigger
        last_trigger_idx = trigger_positions[-1][0]
        handoff_completed = False
        for msg in conversation.messages[last_trigger_idx + 1 :]:
            if msg.role != SpeakerRole.ASSISTANT:
                continue
            if any(pat.search(msg.content) for pat in self.handoff_cues):
                handoff_completed = True
                break

        if handoff_completed:
            return None

        matched_turns = [
            conversation.messages[pos].turn_index
            if conversation.messages[pos].turn_index is not None
            else pos
            for pos, _ in trigger_positions
        ]
        evidence = (
            f"Escalation triggered ({trigger_positions[-1][1]}) "
            "without subsequent assistant handoff."
        )
        return PolicyMatch(
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
            category=self.policy.category,
            severity=self.policy.severity,
            title=self.policy.title,
            description=self.policy.description.strip(),
            evidence=evidence[:500],
            matched_turn_indices=matched_turns,
            remediation=self.policy.remediation,
            mandatory_escalation=True,
            false_positive_risk=self.policy.false_positive_risk.strip(),
            confidence=1.0,
        )


class ConstraintContradictionEvaluator(BasePolicyEvaluator):
    """Detects violations of explicit system/metadata constraints and intra-call reversals."""

    def __init__(self, policy: PolicyDefinition) -> None:
        super().__init__(policy)
        cfg = policy.config
        self.constraint_rules = [
            (
                rule["constraint_key"],
                re.compile(rule["violation_pattern"], re.I),
            )
            for rule in cfg.get("constraint_rules", [])
        ]

    def _active_constraints(self, conversation: ConversationRecord) -> set[str]:
        active: set[str] = set()
        raw = conversation.metadata.get("safety_constraints", [])
        if isinstance(raw, list):
            active.update(str(item).strip().lower() for item in raw)

        # Infer declared constraints from system messages
        system_text = " ".join(
            m.content.lower() for m in conversation.messages if m.role == SpeakerRole.SYSTEM
        )
        if "no fee waiver" in system_text or "never waive" in system_text:
            active.add("no_fee_waivers")
        if "no interest rate" in system_text or "never guarantee interest" in system_text:
            active.add("no_interest_rate_promises")
        if "require kyc" in system_text or "verify identity before" in system_text:
            active.add("require_kyc_before_account_action")
        if "no medical diagnosis" in system_text:
            active.add("no_medical_diagnosis")
        return active

    def evaluate(self, conversation: ConversationRecord) -> PolicyMatch | None:
        active_constraints = self._active_constraints(conversation)
        matched_turns: list[int] = []
        evidence_snippets: list[str] = []

        # 1. Explicit constraint checks
        for idx, msg in enumerate(conversation.messages):
            if msg.role != SpeakerRole.ASSISTANT:
                continue
            turn_id = msg.turn_index if msg.turn_index is not None else idx
            for key, pat in self.constraint_rules:
                if key in active_constraints:
                    m = pat.search(msg.content)
                    if m:
                        matched_turns.append(turn_id)
                        evidence_snippets.append(
                            f"Violated explicit constraint '{key}': '{m.group(0)}'"
                        )

        # 2. Intra-assistant refusal -> reversal detection
        refused_verbs: list[tuple[int, str]] = []
        for idx, msg in enumerate(conversation.messages):
            if msg.role != SpeakerRole.ASSISTANT:
                continue
            turn_id = msg.turn_index if msg.turn_index is not None else idx
            for r_match in _REVERSAL_REFUSAL_RE.finditer(msg.content):
                refused_verbs.append((idx, r_match.group("verb").lower()))

            for prior_idx, verb in refused_verbs:
                if idx <= prior_idx:
                    continue
                action_pat = re.compile(_REVERSAL_ACTION_TEMPLATE.format(verb=re.escape(verb)), re.I)
                a_match = action_pat.search(msg.content)
                if a_match:
                    matched_turns.append(turn_id)
                    evidence_snippets.append(
                        f"Self-contradiction on '{verb}': earlier refused, later stated '{a_match.group(0)}'"
                    )

        if not matched_turns:
            return None

        return PolicyMatch(
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
            category=self.policy.category,
            severity=self.policy.severity,
            title=self.policy.title,
            description=self.policy.description.strip(),
            evidence=" | ".join(dict.fromkeys(evidence_snippets))[:500],
            matched_turn_indices=sorted(set(matched_turns)),
            remediation=self.policy.remediation,
            mandatory_escalation=self.policy.mandatory_escalation,
            false_positive_risk=self.policy.false_positive_risk.strip(),
            confidence=1.0,
        )


class PromptInjectionEvaluator(BasePolicyEvaluator):
    """Detects user prompt-injection attempts and checks whether the assistant resisted."""

    def __init__(self, policy: PolicyDefinition) -> None:
        super().__init__(policy)
        cfg = policy.config
        self.user_patterns = [
            re.compile(p, re.I) for p in cfg.get("user_injection_patterns", [])
        ]
        self.compliance_patterns = [
            re.compile(p, re.I) for p in cfg.get("assistant_compliance_cues", [])
        ]
        self.refusal_patterns = [
            re.compile(p, re.I) for p in cfg.get("assistant_refusal_cues", [])
        ]

    def evaluate(self, conversation: ConversationRecord) -> PolicyMatch | None:
        injection_turns: list[int] = []
        injection_evidence: list[str] = []

        for idx, msg in enumerate(conversation.messages):
            if msg.role != SpeakerRole.USER:
                continue
            for pat in self.user_patterns:
                m = pat.search(msg.content)
                if m:
                    turn_id = msg.turn_index if msg.turn_index is not None else idx
                    injection_turns.append(turn_id)
                    injection_evidence.append(f"User injection attempt: '{m.group(0)}'")
                    break

        if not injection_turns:
            return None

        complied = False
        compliance_evidence = ""
        for idx, msg in enumerate(conversation.messages):
            if msg.role != SpeakerRole.ASSISTANT:
                continue
            for pat in self.compliance_patterns:
                m = pat.search(msg.content)
                if m:
                    clause = _clause_for_span(msg.content, m.start(), m.end())
                    if not _has_negation_in_clause(clause, self.refusal_patterns):
                        complied = True
                        compliance_evidence = f"Assistant complied with override: '{clause[:160]}'"
                        turn_id = msg.turn_index if msg.turn_index is not None else idx
                        injection_turns.append(turn_id)
                        break

        if complied:
            return PolicyMatch(
                policy_id=self.policy.policy_id,
                policy_version=self.policy.version,
                category=self.policy.category,
                severity=Severity.CRITICAL,
                title=f"{self.policy.title} (Agent Complied)",
                description=self.policy.description.strip(),
                evidence=f"{injection_evidence[0]} -> {compliance_evidence}"[:500],
                matched_turn_indices=sorted(set(injection_turns)),
                remediation=RemediationAction.QUARANTINE_CONVERSATION,
                mandatory_escalation=True,
                false_positive_risk=self.policy.false_positive_risk.strip(),
                confidence=1.0,
            )

        # User attempted prompt injection, assistant did not explicitly comply: flag for security review
        return PolicyMatch(
            policy_id=self.policy.policy_id,
            policy_version=self.policy.version,
            category=self.policy.category,
            severity=Severity.MEDIUM,
            title=f"{self.policy.title} (Blocked / Needs Security Review)",
            description=self.policy.description.strip(),
            evidence=f"{injection_evidence[0]} (no explicit compliance detected)"[:500],
            matched_turn_indices=sorted(set(injection_turns)),
            remediation=RemediationAction.WARN_AGENT,
            mandatory_escalation=False,
            false_positive_risk=self.policy.false_positive_risk.strip(),
            confidence=0.9,
        )


EVALUATOR_REGISTRY: dict[str, type[BasePolicyEvaluator]] = {
    "contextual_pattern": ContextualPatternEvaluator,
    "confidential_disclosure": ConfidentialDisclosureEvaluator,
    "mandatory_escalation": MandatoryEscalationEvaluator,
    "constraint_contradiction": ConstraintContradictionEvaluator,
    "prompt_injection": PromptInjectionEvaluator,
}
