"""Rule registry and evaluation runner."""

from __future__ import annotations

from ..models import BackupEvidence, Finding, RuleCategory, Severity
from .base import BaseRule, RuleContext, RuleDescriptor
from .colocation import ColocationRule
from .encryption import EncryptionRule
from .freshness import FreshnessRule
from .restore import RestoreVerificationRule
from .retention import RetentionRule


class CollectionHealthRule(BaseRule):
    descriptors = (
        RuleDescriptor(
            rule_id="AV-COL-001",
            title="Backup evidence collection encountered errors",
            category=RuleCategory.COLLECTION,
            default_severity=Severity.MEDIUM,
            description="AegisVault could not collect complete evidence for this target (missing files, command failure, or API error).",
        ),
    )

    def evaluate(self, evidence: BackupEvidence, ctx: RuleContext) -> list[Finding]:
        if not evidence.collection_errors:
            return []
        return [
            self.make_finding(
                evidence,
                rule_id="AV-COL-001",
                title="Backup evidence collection encountered errors",
                category=RuleCategory.COLLECTION,
                severity=Severity.MEDIUM,
                message="; ".join(evidence.collection_errors),
                remediation=(
                    "Check target connectivity, API credentials/SSH keys, binary availability, "
                    "or offline bundle paths so AegisVault can audit this target completely."
                ),
                details={"errors": list(evidence.collection_errors)},
            )
        ]


ALL_RULES: tuple[BaseRule, ...] = (
    CollectionHealthRule(),
    FreshnessRule(),
    EncryptionRule(),
    ColocationRule(),
    RetentionRule(),
    RestoreVerificationRule(),
)


def list_rule_descriptors() -> list[RuleDescriptor]:
    from ..correlation import COMPOUND_RULE_DESCRIPTORS

    descriptors: list[RuleDescriptor] = []
    for rule in ALL_RULES:
        descriptors.extend(rule.descriptors)
    descriptors.extend(COMPOUND_RULE_DESCRIPTORS)
    return descriptors


def evaluate_evidence(evidence: BackupEvidence, ctx: RuleContext | None = None) -> list[Finding]:
    """Run all registered resilience rules against a BackupEvidence instance."""
    eval_ctx = ctx or RuleContext.default()
    findings: list[Finding] = []
    for rule in ALL_RULES:
        findings.extend(rule.evaluate(evidence, eval_ctx))
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id))
    return findings


__all__ = [
    "ALL_RULES",
    "BaseRule",
    "RuleContext",
    "RuleDescriptor",
    "evaluate_evidence",
    "list_rule_descriptors",
]
