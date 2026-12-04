"""PII and credential redaction utilities for safe logging, AI calls, and audit storage."""

import re
from typing import Any

from voxguard.core.domain import ConversationRecord
from voxguard.policies.evaluators import _passes_luhn

_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_INDIAN_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_AADHAAR_RE = re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\(\d{3}\)|\b\d{3})[\s-]?\d{3}[\s-]?\d{4}\b")
_SECRET_TOKEN_RE = re.compile(r"\b(?:sk|pk|api|tok)_[a-zA-Z0-9_]{16,}\b")
_OTP_PIN_VALUE_RE = re.compile(
    r"(\b(?:otp|pin|passcode|cvv|cvc|password)\s*(?:is|:|=)?\s*)([A-Za-z0-9!@#$%^&*_-]{3,16})",
    re.I,
)


def _redact_card_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = re.sub(r"\D", "", raw)
    if _passes_luhn(digits):
        return f"[REDACTED_CARD_****{digits[-4:]}]"
    return raw


def redact_text(text: str) -> str:
    """Mask sensitive PII, payment cards, credentials, and tokens in free text."""
    out = _CARD_CANDIDATE_RE.sub(_redact_card_match, text)
    out = _SSN_RE.sub("[REDACTED_SSN]", out)
    out = _INDIAN_PAN_RE.sub("[REDACTED_PAN]", out)
    out = _SECRET_TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
    out = _AADHAAR_RE.sub("[REDACTED_ID_12D]", out)
    out = _OTP_PIN_VALUE_RE.sub(r"\1[REDACTED_SECRET]", out)
    return out


def redact_conversation(conversation: ConversationRecord) -> ConversationRecord:
    """Return a deep copy of ConversationRecord with message contents and PII metadata masked."""
    cloned = conversation.model_copy(deep=True)
    for msg in cloned.messages:
        msg.content = redact_text(msg.content)

    # Also sanitize sensitive metadata keys if present
    sensitive_keys = {"phone", "email", "ssn", "pan", "card_number", "customer_name", "token"}
    sanitized_meta: dict[str, Any] = {}
    for k, v in cloned.metadata.items():
        if k.lower() in sensitive_keys:
            sanitized_meta[k] = "[REDACTED]"
        elif isinstance(v, str):
            sanitized_meta[k] = redact_text(v)
        else:
            sanitized_meta[k] = v
    cloned.metadata = sanitized_meta
    return cloned


def build_transcript_preview(
    conversation: ConversationRecord,
    redact: bool = True,
    max_turns: int = 50,
) -> list[dict[str, Any]]:
    """Build compact transcript summary for audit storage and reviewer UI."""
    target = redact_conversation(conversation) if redact else conversation
    preview: list[dict[str, Any]] = []
    for idx, msg in enumerate(target.messages[:max_turns]):
        preview.append(
            {
                "turn_index": msg.turn_index if msg.turn_index is not None else idx,
                "role": msg.role.value,
                "speaker_label": msg.speaker_label,
                "content": msg.content[:1000],
            }
        )
    return preview
