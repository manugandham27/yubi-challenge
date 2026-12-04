"""Deterministic policy engine executing compiled YAML policy evaluators."""

from voxguard.core.domain import ConversationRecord, PolicyMatch
from voxguard.core.exceptions import PolicyLoadError
from voxguard.policies.evaluators import EVALUATOR_REGISTRY, BasePolicyEvaluator
from voxguard.policies.loader import PolicyCatalog


class PolicyEngine:
    """Runs deterministic contextual policies mapped to a conversation's policy profile."""

    def __init__(self, catalog: PolicyCatalog) -> None:
        self.catalog = catalog
        self._evaluators: dict[str, BasePolicyEvaluator] = {}
        for policy in catalog.policies:
            evaluator_cls = EVALUATOR_REGISTRY.get(policy.evaluator)
            if evaluator_cls is None:
                raise PolicyLoadError(
                    f"Policy {policy.policy_id} specifies unknown evaluator {policy.evaluator!r}"
                )
            self._evaluators[policy.policy_id] = evaluator_cls(policy)

    @property
    def policy_set_version(self) -> str:
        """Combined semantic version and SHA-256 fingerprint for replayability."""
        return f"{self.catalog.version}+{self.catalog.catalog_sha256}"

    def evaluate(self, conversation: ConversationRecord) -> list[PolicyMatch]:
        """Evaluate all deterministic policies enabled for the conversation's profile."""
        enabled = self.catalog.get_policies_for_profile(conversation.policy_profile)
        findings: list[PolicyMatch] = []
        for pol in enabled:
            evaluator = self._evaluators[pol.policy_id]
            match = evaluator.evaluate(conversation)
            if match is not None:
                findings.append(match)
        return findings
