"""Explicit exception hierarchy for VoxGuard."""


class VoxGuardError(Exception):
    """Base exception for VoxGuard domain errors."""


class InputValidationError(VoxGuardError):
    """Raised when input conversation or request fails domain validation."""


class PayloadTooLargeError(VoxGuardError):
    """Raised when incoming request exceeds configured size or turn limits."""


class PolicyLoadError(VoxGuardError):
    """Raised when policy YAML definitions are invalid or missing."""


class InvariantViolationError(VoxGuardError):
    """Raised if a safety invariant is violated and cannot be safely reconciled."""


class AIAnalysisError(VoxGuardError):
    """Raised when contextual AI analysis fails or returns untrusted output."""


class IdempotencyConflictError(VoxGuardError):
    """Raised when an idempotency key is reused with a different conversation payload."""


class AuditPersistenceError(VoxGuardError):
    """Raised when the audit store fails to persist a decision record."""
