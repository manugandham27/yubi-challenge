"""Audit module exports."""

from voxguard.audit.hash_chain import (
    GENESIS_HASH,
    ChainVerificationResult,
    compute_payload_sha256,
    compute_record_hash,
    verify_audit_chain,
)
from voxguard.audit.redaction import build_transcript_preview, redact_conversation, redact_text
from voxguard.audit.repository import AuditRepository

__all__ = [
    "AuditRepository",
    "ChainVerificationResult",
    "GENESIS_HASH",
    "build_transcript_preview",
    "compute_payload_sha256",
    "compute_record_hash",
    "redact_conversation",
    "redact_text",
    "verify_audit_chain",
]
