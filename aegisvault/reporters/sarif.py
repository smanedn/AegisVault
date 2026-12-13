"""SARIF 2.1.0 reporter for GitHub Code Scanning and CI security pipelines."""

from __future__ import annotations

import json
from typing import Any

from ..models import AuditReport, Severity
from ..rules import list_rule_descriptors


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _sarif_security_score(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.5",
        Severity.MEDIUM: "5.0",
        Severity.LOW: "2.5",
        Severity.INFO: "1.0",
    }[severity]


def render_sarif(report: AuditReport, *, config_uri: str = "aegisvault.toml") -> str:
    rules_payload: list[dict[str, Any]] = []
    for desc in list_rule_descriptors():
        rules_payload.append(
            {
                "id": desc.rule_id,
                "name": desc.title,
                "shortDescription": {"text": desc.title},
                "fullDescription": {"text": desc.description},
                "defaultConfiguration": {"level": _sarif_level(desc.default_severity)},
                "properties": {
                    "category": desc.category.value,
                    "security-severity": _sarif_security_score(desc.default_severity),
                    "tags": ["backup", "resilience", desc.category.value],
                },
            }
        )

    results_payload: list[dict[str, Any]] = []
    for finding in report.findings:
        results_payload.append(
            {
                "ruleId": finding.rule_id,
                "level": _sarif_level(finding.severity),
                "message": {
                    "text": f"[{finding.target_id}] {finding.message} Remediation: {finding.remediation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": config_uri},
                        },
                        "logicalLocations": [
                            {
                                "name": finding.target_id,
                                "fullyQualifiedName": f"{finding.environment}/{finding.asset_id}/{finding.target_id}",
                                "kind": "backup-target",
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": finding.severity.value,
                    "category": finding.category.value,
                    "backend": finding.backend,
                    "asset_id": finding.asset_id,
                    "hostname": finding.hostname,
                    "evidence": finding.evidence,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisVault",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/smanedn/AegisVault",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
                "properties": {
                    "resilience_score": report.resilience_score,
                    "grade": report.grade,
                    "targets_audited": report.targets_audited,
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"
