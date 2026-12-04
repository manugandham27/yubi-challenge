"""YAML policy loader with strict schema validation and deterministic version hashing."""

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator

from voxguard.core.domain import RemediationAction, Severity, ViolationCategory
from voxguard.core.exceptions import PolicyLoadError


class PolicyDefinition(BaseModel):
    """Single declarative safety policy loaded from YAML."""

    policy_id: str = Field(..., min_length=3, max_length=64)
    version: str = Field(..., min_length=1, max_length=32)
    category: ViolationCategory
    severity: Severity
    title: str
    description: str
    evaluator: str
    remediation: RemediationAction
    mandatory_escalation: bool = False
    false_positive_risk: str = ""
    limitations: str = ""
    config: dict[str, Any] = Field(default_factory=dict)


class ProfileDefinition(BaseModel):
    """Named profile mapping to enabled policy IDs."""

    enabled_policies: list[str] = Field(default_factory=list)


class PolicyCatalog(BaseModel):
    """Complete validated policy catalog and computed content hash."""

    version: str
    description: str = ""
    profiles: dict[str, ProfileDefinition]
    policies: list[PolicyDefinition]
    catalog_sha256: str = ""

    @field_validator("policies")
    @classmethod
    def ensure_unique_policy_ids(cls, policies: list[PolicyDefinition]) -> list[PolicyDefinition]:
        seen: set[str] = set()
        for pol in policies:
            if pol.policy_id in seen:
                raise ValueError(f"Duplicate policy_id detected: {pol.policy_id}")
            seen.add(pol.policy_id)
        return policies

    def get_policies_for_profile(self, profile_name: str) -> list[PolicyDefinition]:
        """Return enabled policies for the requested profile, falling back to default if unknown?
        Actually raise PolicyLoadError if unknown so profiles aren't silently bypassed!
        """
        if profile_name not in self.profiles:
            raise PolicyLoadError(f"Unknown policy profile: {profile_name!r}")
        enabled = set(self.profiles[profile_name].enabled_policies)
        return [p for p in self.policies if p.policy_id in enabled]


def load_policy_catalog(policy_path: Path) -> PolicyCatalog:
    """Load, validate, and fingerprint a YAML policy catalog."""
    if not policy_path.exists():
        raise PolicyLoadError(f"Policy configuration file not found: {policy_path}")
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
        if not isinstance(raw_data, dict):
            raise PolicyLoadError("Policy YAML root must be a mapping.")
        catalog = PolicyCatalog.model_validate(raw_data)
        # Verify profile references exist
        known_ids = {p.policy_id for p in catalog.policies}
        for prof_name, prof in catalog.profiles.items():
            unknown = set(prof.enabled_policies) - known_ids
            if unknown:
                raise PolicyLoadError(
                    f"Profile {prof_name!r} references unknown policy IDs: {sorted(unknown)}"
                )
        canonical = json.dumps(raw_data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        catalog.catalog_sha256 = hashlib.sha256(canonical).hexdigest()[:16]
        return catalog
    except PolicyLoadError:
        raise
    except Exception as exc:
        raise PolicyLoadError(f"Failed to load policy catalog from {policy_path}: {exc}") from exc
