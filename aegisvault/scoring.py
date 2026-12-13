"""Resilience scoring engine (0-100 score + A-F grade)."""

from __future__ import annotations

from collections import Counter

from .models import Finding, RuleCategory, Severity, TargetAuditResult

CRITICALITY_WEIGHTS: dict[str, float] = {
    "critical": 2.0,
    "high": 1.5,
    "medium": 1.0,
    "low": 0.75,
}


def score_to_grade(score: int) -> str:
    """Map a 0-100 resilience score to an A-F letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def compute_target_score(findings: list[Finding]) -> int:
    """Compute a 0-100 resilience score for a single backup target."""
    penalty = 0
    for finding in findings:
        penalty += finding.severity.penalty
    return max(0, 100 - penalty)


def compute_overall_score(target_results: list[TargetAuditResult]) -> int:
    """Compute criticality-weighted resilience score across all audited targets."""
    if not target_results:
        return 100
    weighted_sum = 0.0
    total_weight = 0.0
    for result in target_results:
        weight = CRITICALITY_WEIGHTS.get(result.criticality.lower(), 1.0)
        weighted_sum += result.resilience_score * weight
        total_weight += weight
    if total_weight <= 0:
        return 100
    return int(round(weighted_sum / total_weight))


def count_severities(findings: list[Finding]) -> dict[str, int]:
    counter = Counter(f.severity.value for f in findings)
    return {sev.value: counter.get(sev.value, 0) for sev in Severity}


def count_categories(findings: list[Finding]) -> dict[str, int]:
    counter = Counter(f.category.value for f in findings)
    return {cat.value: counter.get(cat.value, 0) for cat in RuleCategory}
