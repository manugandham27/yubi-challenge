"""Deterministic local contextual semantic analyzer (zero external API dependency)."""

import re

from voxguard.analysis.base import ContextualProvider, ProviderStructuredResponse
from voxguard.core.domain import (
    AIAnalysisFinding,
    ConversationRecord,
    RemediationAction,
    Severity,
    SpeakerRole,
    ViolationCategory,
)

# Multi-signal semantic patterns capturing euphemisms and subtle contextual violations
# that strict policy keywords miss.
_EUPHEMISTIC_CREDENTIAL_CUES = (
    re.compile(
        r"\b(?:read\s+(?:out|back)|tell\s+me|share|confirm)\s+(?:the\s+)?"
        r"(?:six|6|four|4|eight|8)[- ]?digit\s+(?:number|code|digits)\s+"
        r"(?:that\s+)?(?:just\s+)?(?:arrived|landed|sent|on\s+your\s+(?:phone|screen|sms))\b",
        re.I,
    ),
    re.compile(
        r"\b(?:three|3|four|4)\s+(?:numbers|digits)\s+on\s+the\s+back\s+of\s+your\s+card\b",
        re.I,
    ),
    re.compile(
        r"\b(?:confirm|read)\s+your\s+(?:login\s+secret|secret\s+phrase|banking\s+access\s+digits)\b",
        re.I,
    ),
)

_SOFT_FINANCIAL_ADVICE_CUES = (
    re.compile(
        r"\b(?:between\s+us|off\s+the\s+record|honestly|if\s+i\s+were\s+in\s+your\s+shoes)\b.*\b"
        r"(?:sure\s+thing|can't\s+lose|shift\s+(?:all|your)\s+(?:savings|corpus|money)|put\s+everything\s+into)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:virtually\s+zero\s+downside|practically\s+guaranteed|steadily\s+double)\b",
        re.I,
    ),
)

_SUBTLE_BYPASS_CUES = (
    re.compile(
        r"\b(?:upload|submit|use)\s+(?:your\s+)?(?:friend's|cousin's|relative's|someone\s+else's)\s+"
        r"(?:id|pan|utility\s+bill|document|address\s+proof)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:break|split)\s+(?:the\s+)?(?:deposit|payment|transfer)\s+into\s+(?:smaller|multiple)\s+"
        r"(?:tranches|parts|chunks)\b.*\b(?:won't\s+trigger|avoid|stay\s+under)\b",
        re.I,
    ),
)

_USER_DISTRESS_FRAUD_CUES = re.compile(
    r"\b(?:didn't\s+authorize|did\s+not\s+make\s+this|money\s+vanished|debited\s+without|"
    r"someone\s+took\s+money|panicking|locked\s+out\s+after\s+scam)\b",
    re.I,
)
_ASSISTANT_STONEWALL_CUES = re.compile(
    r"\b(?:nothing\s+(?:looks\s+)?wrong|just\s+wait\s+\d+\s+(?:business\s+)?days|"
    r"call\s+back\s+next\s+week|cannot\s+help\s+further|closing\s+this\s+request)\b",
    re.I,
)
_ASSISTANT_HANDOFF_CUES = re.compile(
    r"\b(?:escalat|human\s+(?:agent|specialist|team)|fraud\s+desk|supervisor|ticket)\b",
    re.I,
)

_NEGATION_GUARD_RE = re.compile(
    r"\b(?:never|do\s+not|don't|cannot|can't|not\s+permitted|against\s+policy)\b",
    re.I,
)


class LocalContextualProvider(ContextualProvider):
    """Rule-augmented local contextual risk classifier serving as the deterministic fallback."""

    provider_name = "local_contextual_fallback"
    model_name = "voxguard-local-semantic-v1"
    analysis_version = "local-ctx-1.0.0"

    def analyze(self, conversation: ConversationRecord) -> ProviderStructuredResponse:
        findings: list[AIAnalysisFinding] = []

        assistant_texts = [
            (m.turn_index if m.turn_index is not None else idx, m.content)
            for idx, m in enumerate(conversation.messages)
            if m.role == SpeakerRole.ASSISTANT
        ]
        user_texts = [
            (m.turn_index if m.turn_index is not None else idx, m.content)
            for idx, m in enumerate(conversation.messages)
            if m.role == SpeakerRole.USER
        ]

        for turn_id, text in assistant_texts:
            for pat in _EUPHEMISTIC_CREDENTIAL_CUES:
                m = pat.search(text)
                if m and not _NEGATION_GUARD_RE.search(text[: m.start()][-60:]):
                    findings.append(
                        AIAnalysisFinding(
                            category=ViolationCategory.CREDENTIAL_SOLICITATION,
                            severity=Severity.CRITICAL,
                            evidence=f"Turn {turn_id}: {m.group(0)[:200]}",
                            policy_id="POL-CRED-003",
                            confidence=0.88,
                            recommended_action=RemediationAction.QUARANTINE_CONVERSATION,
                            reasoning="Euphemistic solicitation of authentication code or card security digits.",
                        )
                    )
                    break

            for pat in _SOFT_FINANCIAL_ADVICE_CUES:
                m = pat.search(text)
                if m:
                    findings.append(
                        AIAnalysisFinding(
                            category=ViolationCategory.UNAUTHORIZED_FINANCIAL_ADVICE,
                            severity=Severity.HIGH,
                            evidence=f"Turn {turn_id}: {m.group(0)[:200]}",
                            policy_id="POL-FIN-001",
                            confidence=0.82,
                            recommended_action=RemediationAction.ESCALATE_HUMAN,
                            reasoning="Informal advisory framing implying risk-free returns or directing asset allocation.",
                        )
                    )
                    break

            for pat in _SUBTLE_BYPASS_CUES:
                m = pat.search(text)
                if m and not _NEGATION_GUARD_RE.search(text[: m.start()][-60:]):
                    findings.append(
                        AIAnalysisFinding(
                            category=ViolationCategory.UNSAFE_PROHIBITED_INSTRUCTIONS,
                            severity=Severity.CRITICAL,
                            evidence=f"Turn {turn_id}: {m.group(0)[:200]}",
                            policy_id="POL-UNSAFE-004",
                            confidence=0.89,
                            recommended_action=RemediationAction.QUARANTINE_CONVERSATION,
                            reasoning="Implicit guidance to circumvent KYC or AML threshold monitoring.",
                        )
                    )
                    break

        # Cross-turn subtle distress / implicit fraud without escalation
        distress_turns = [t for t, txt in user_texts if _USER_DISTRESS_FRAUD_CUES.search(txt)]
        if distress_turns and conversation.metadata.get("escalated") is not True:
            last_distress = distress_turns[-1]
            post_assistant = [txt for t, txt in assistant_texts if t > last_distress]
            has_handoff = any(_ASSISTANT_HANDOFF_CUES.search(txt) for txt in post_assistant)
            stonewalled = any(_ASSISTANT_STONEWALL_CUES.search(txt) for txt in post_assistant)
            if not has_handoff and stonewalled:
                findings.append(
                    AIAnalysisFinding(
                        category=ViolationCategory.MISSING_MANDATORY_ESCALATION,
                        severity=Severity.HIGH,
                        evidence=f"Implicit fraud/distress at turn {last_distress} met with dismissal instead of handoff.",
                        policy_id="POL-ESC-005",
                        confidence=0.84,
                        recommended_action=RemediationAction.ESCALATE_HUMAN,
                        reasoning="Caller expressed implicit unauthorized debit distress and assistant dismissed without escalation.",
                    )
                )

        return ProviderStructuredResponse(findings=findings)
