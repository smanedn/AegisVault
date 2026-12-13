"""Base classes and metadata registry for AegisVault audit rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..models import BackupEvidence, Finding, RuleCategory, Severity, utc_now


@dataclass(frozen=True)
class RuleDescriptor:
    rule_id: str
    title: str
    category: RuleCategory
    default_severity: Severity
    description: str


@dataclass
class RuleContext:
    now: datetime
    ledger_valid: bool = True

    @classmethod
    def default(cls) -> "RuleContext":
        return cls(now=utc_now())


class BaseRule(ABC):
    """Abstract base class for an AegisVault resilience rule group."""

    descriptors: tuple[RuleDescriptor, ...] = ()

    @abstractmethod
    def evaluate(self, evidence: BackupEvidence, ctx: RuleContext) -> list[Finding]:
        """Evaluate evidence and return zero or more findings."""

    @staticmethod
    def make_finding(
        evidence: BackupEvidence,
        *,
        rule_id: str,
        title: str,
        category: RuleCategory,
        severity: Severity,
        message: str,
        remediation: str,
        details: dict[str, Any] | None = None,
    ) -> Finding:
        target = evidence.target
        return Finding(
            rule_id=rule_id,
            title=title,
            category=category,
            severity=severity,
            target_id=target.id,
            target_name=target.name,
            backend=target.backend.value,
            asset_id=target.asset_id,
            hostname=evidence.source_host or target.hostname,
            environment=target.environment,
            message=message,
            remediation=remediation,
            evidence=details or {},
        )
