"""AegisInfra correlation and compound risk engine (exposure x resilience)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

from .collectors.base import normalize_host, short_hostname
from .models import (
    AuditReport,
    BackupTargetConfig,
    CompoundRisk,
    CorrelationSummary,
    ExposureFindingRef,
    RuleCategory,
    Severity,
    TargetAuditResult,
)
from .rules.base import RuleDescriptor

COMPOUND_RULE_DESCRIPTORS: tuple[RuleDescriptor, ...] = (
    RuleDescriptor(
        rule_id="AV-CMP-001",
        title="Exposed host lacks recoverable or isolated backups",
        category=RuleCategory.COMPOUND,
        default_severity=Severity.CRITICAL,
        description=(
            "AegisInfra detected HIGH/CRITICAL infrastructure exposure on a host whose backups are "
            "missing, co-located on the same host/disk, destructively mirrored, or never restore-tested."
        ),
    ),
    RuleDescriptor(
        rule_id="AV-CMP-002",
        title="Exposed host has unencrypted backup storage or transport",
        category=RuleCategory.COMPOUND,
        default_severity=Severity.CRITICAL,
        description=(
            "AegisInfra detected HIGH/CRITICAL exposure on a host paired with unencrypted backup "
            "repositories or plaintext backup transport."
        ),
    ),
    RuleDescriptor(
        rule_id="AV-CMP-003",
        title="Exposed host has stale backups, missing retention, or unverified restores",
        category=RuleCategory.COMPOUND,
        default_severity=Severity.HIGH,
        description=(
            "AegisInfra detected MEDIUM+ exposure on a host paired with stale RPO backups, "
            "missing retention pruning, or stale/integrity-only restore verification."
        ),
    ),
    RuleDescriptor(
        rule_id="AV-CMP-004",
        title="Exposed host has degraded backup resilience posture",
        category=RuleCategory.COMPOUND,
        default_severity=Severity.MEDIUM,
        description=(
            "AegisInfra detected MEDIUM+ exposure on a host whose backup target resilience score is below 80."
        ),
    ),
)

_CMP_001_RULES = {"AV-AGE-001", "AV-LOC-001", "AV-LOC-002", "AV-RET-001", "AV-RST-001", "AV-RST-004"}
_CMP_002_RULES = {"AV-ENC-001", "AV-ENC-002"}
_CMP_003_RULES = {"AV-AGE-002", "AV-AGE-003", "AV-RET-002", "AV-RST-002", "AV-RST-003"}
_HOST_SUFFIX_RE = re.compile(r"[:/]")


def _extract_explicit_target_host(target_str: str) -> str:
    """Return an explicit non-local host/IP embedded in an AegisInfra finding target, if any."""
    raw = (target_str or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
        norm = normalize_host(host)
        return "" if norm in ("", "localhost") else norm
    # Unix file paths like /var/run/docker.sock are local targets, not remote hostnames
    if raw.startswith(("/", "./", "../")):
        return ""
    token = raw.split("@")[-1]
    host_part = _HOST_SUFFIX_RE.split(token, maxsplit=1)[0]
    if not host_part or host_part.isdigit():
        return ""
    if "." in host_part or host_part.replace("-", "").isalnum():
        norm = normalize_host(host_part)
        return "" if norm in ("", "localhost") else norm
    return ""


def _extract_host_candidates(target_str: str, fallback_hostname: str) -> set[str]:
    """Extract normalized host and short-host keys from an AegisInfra finding target."""
    keys: set[str] = set()

    def _add(raw_host: str) -> None:
        norm = normalize_host(raw_host)
        if norm and norm != "localhost":
            keys.add(norm)
            sh = short_hostname(norm)
            if sh:
                keys.add(sh)

    explicit = _extract_explicit_target_host(target_str)
    if explicit:
        _add(explicit)
    elif fallback_hostname:
        _add(fallback_hostname)

    return keys


def _primary_host_label(finding: ExposureFindingRef) -> str:
    explicit = _extract_explicit_target_host(finding.target)
    if explicit:
        return explicit
    if finding.source_hostname:
        return finding.source_hostname
    return (finding.target or "").strip()


def load_aegisinfra_reports(paths: Iterable[str | Path]) -> tuple[list[str], list[ExposureFindingRef]]:
    """Load one or more AegisInfra JSON reports and normalize their findings."""
    sources: list[str] = []
    exposures: list[ExposureFindingRef] = []

    for raw_path in paths:
        p = Path(raw_path)
        if not p.is_file():
            raise FileNotFoundError(f"AegisInfra report file not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
            raise ValueError(f"Invalid AegisInfra report format in '{p}': expected JSON object with 'findings' list.")
        sources.append(str(p))
        report_host = str(data.get("hostname", "")).strip()

        for item in data["findings"]:
            if not isinstance(item, dict):
                continue
            sev_raw = str(item.get("severity", "INFO")).strip()
            try:
                sev = Severity.from_str(sev_raw)
            except ValueError:
                sev = Severity.INFO
            exposures.append(
                ExposureFindingRef(
                    category=str(item.get("category", "unknown")),
                    target=str(item.get("target", report_host)),
                    title=str(item.get("title", "Unnamed exposure finding")),
                    severity=sev,
                    source_hostname=report_host,
                    description=str(item.get("description", "")),
                    remediation=str(item.get("remediation", "")),
                )
            )

    return sources, exposures


def _target_host_keys(target: BackupTargetConfig, result: TargetAuditResult) -> set[str]:
    keys: set[str] = set()
    candidates = [
        target.hostname,
        target.source_host,
        result.hostname,
        target.asset_id,
        *target.host_aliases,
    ]
    for c in candidates:
        norm = normalize_host(c)
        if norm and norm != "localhost":
            keys.add(norm)
            sh = short_hostname(norm)
            if sh:
                keys.add(sh)
    return keys


def _format_exposure_highlight(exp: ExposureFindingRef) -> str:
    return f"[{exp.severity.value.upper()}] {exp.category}: {exp.title} ({exp.target})"


def correlate_with_aegisinfra(
    report: AuditReport,
    targets: list[BackupTargetConfig],
    aegisinfra_paths: Iterable[str | Path],
) -> CorrelationSummary:
    """Correlate AegisInfra exposure findings with AegisVault backup resilience results."""
    sources, exposures = load_aegisinfra_reports(aegisinfra_paths)
    target_by_id = {t.id: t for t in targets}

    # Precompute host keys for each exposure finding
    exposure_keys: list[tuple[ExposureFindingRef, set[str]]] = [
        (exp, _extract_host_candidates(exp.target, exp.source_hostname))
        for exp in exposures
    ]

    matched_exposure_indices: set[int] = set()
    matched_targets = 0
    compound_risks: list[CompoundRisk] = []

    for res in report.targets:
        t_cfg = target_by_id.get(res.target_id)
        t_keys = _target_host_keys(t_cfg, res) if t_cfg else {normalize_host(res.hostname), short_hostname(res.hostname)}
        t_keys.discard("")
        t_keys.discard("localhost")

        matched_exps: list[ExposureFindingRef] = []
        for idx, (exp, e_keys) in enumerate(exposure_keys):
            if t_keys & e_keys:
                matched_exps.append(exp)
                matched_exposure_indices.add(idx)

        if not matched_exps:
            continue

        matched_targets += 1
        max_exp_sev = max(matched_exps, key=lambda e: e.severity.rank).severity
        if max_exp_sev.rank < Severity.MEDIUM.rank:
            continue

        highlights = [
            _format_exposure_highlight(e)
            for e in sorted(matched_exps, key=lambda e: -e.severity.rank)[:5]
        ]
        res_rule_ids = {f.rule_id for f in res.findings}
        res_gaps = [f"{f.rule_id} ({f.severity.value.upper()}): {f.title}" for f in res.findings]
        host_label = res.hostname or (t_cfg.hostname if t_cfg else res.target_id)

        emitted_for_target = False

        if max_exp_sev.rank >= Severity.HIGH.rank and (res_rule_ids & _CMP_001_RULES):
            gaps_001 = [f.rule_id for f in res.findings if f.rule_id in _CMP_001_RULES]
            compound_risks.append(
                CompoundRisk(
                    risk_id="AV-CMP-001",
                    title="Exposed host lacks recoverable or isolated backups",
                    asset_id=res.asset_id,
                    hostname=host_label,
                    target_id=res.target_id,
                    target_name=res.target_name,
                    risk_level=Severity.CRITICAL,
                    exposure_severity=max_exp_sev,
                    exposure_count=len(matched_exps),
                    exposure_highlights=highlights,
                    resilience_score=res.resilience_score,
                    resilience_grade=res.grade,
                    resilience_gaps=res_gaps,
                    summary=(
                        f"Host '{host_label}' has {len(matched_exps)} AegisInfra exposure finding(s) "
                        f"(max {max_exp_sev.value.upper()}) combined with critical backup recovery gaps: "
                        f"{', '.join(sorted(gaps_001))}."
                    ),
                    remediation=(
                        "Prioritize isolating/remediating the exposed services reported by AegisInfra AND "
                        "establish off-host, versioned, restore-verified backups for this asset immediately."
                    ),
                )
            )
            emitted_for_target = True

        if max_exp_sev.rank >= Severity.HIGH.rank and (res_rule_ids & _CMP_002_RULES):
            gaps_002 = [f.rule_id for f in res.findings if f.rule_id in _CMP_002_RULES]
            compound_risks.append(
                CompoundRisk(
                    risk_id="AV-CMP-002",
                    title="Exposed host has unencrypted backup storage or transport",
                    asset_id=res.asset_id,
                    hostname=host_label,
                    target_id=res.target_id,
                    target_name=res.target_name,
                    risk_level=Severity.CRITICAL,
                    exposure_severity=max_exp_sev,
                    exposure_count=len(matched_exps),
                    exposure_highlights=highlights,
                    resilience_score=res.resilience_score,
                    resilience_grade=res.grade,
                    resilience_gaps=res_gaps,
                    summary=(
                        f"Host '{host_label}' has {max_exp_sev.value.upper()} infrastructure exposure while "
                        f"backup confidentiality is unprotected ({', '.join(sorted(gaps_002))})."
                    ),
                    remediation=(
                        "Enable client-side encryption at rest and encrypted transport (SSH/HTTPS) so an "
                        "attacker exploiting the exposed surface cannot silently read backup archives."
                    ),
                )
            )
            emitted_for_target = True

        if max_exp_sev.rank >= Severity.MEDIUM.rank and (res_rule_ids & _CMP_003_RULES):
            gaps_003 = [f.rule_id for f in res.findings if f.rule_id in _CMP_003_RULES]
            compound_risks.append(
                CompoundRisk(
                    risk_id="AV-CMP-003",
                    title="Exposed host has stale backups, missing retention, or unverified restores",
                    asset_id=res.asset_id,
                    hostname=host_label,
                    target_id=res.target_id,
                    target_name=res.target_name,
                    risk_level=Severity.HIGH,
                    exposure_severity=max_exp_sev,
                    exposure_count=len(matched_exps),
                    exposure_highlights=highlights,
                    resilience_score=res.resilience_score,
                    resilience_grade=res.grade,
                    resilience_gaps=res_gaps,
                    summary=(
                        f"Host '{host_label}' has {max_exp_sev.value.upper()} exposure paired with "
                        f"operational backup gaps ({', '.join(sorted(gaps_003))})."
                    ),
                    remediation=(
                        "Bring backups inside RPO, enforce multi-tier retention pruning, and run "
                        "'aegisvault verify-restore' while hardening the exposed attack surface."
                    ),
                )
            )
            emitted_for_target = True

        if not emitted_for_target and res.resilience_score < 80:
            compound_risks.append(
                CompoundRisk(
                    risk_id="AV-CMP-004",
                    title="Exposed host has degraded backup resilience posture",
                    asset_id=res.asset_id,
                    hostname=host_label,
                    target_id=res.target_id,
                    target_name=res.target_name,
                    risk_level=Severity.MEDIUM,
                    exposure_severity=max_exp_sev,
                    exposure_count=len(matched_exps),
                    exposure_highlights=highlights,
                    resilience_score=res.resilience_score,
                    resilience_grade=res.grade,
                    resilience_gaps=res_gaps,
                    summary=(
                        f"Host '{host_label}' has {max_exp_sev.value.upper()} exposure and a degraded "
                        f"resilience score of {res.resilience_score}/100 (Grade {res.grade})."
                    ),
                    remediation=(
                        "Resolve remaining AegisVault findings to raise resilience above 80/100 and mitigate "
                        "the exposure findings flagged by AegisInfra."
                    ),
                )
            )

    # Identify exposed hosts (MEDIUM+) with no matching backup target configured in AegisVault
    unmatched_hosts_set: set[str] = set()
    for idx, (exp, _) in enumerate(exposure_keys):
        if idx not in matched_exposure_indices and exp.severity.rank >= Severity.MEDIUM.rank:
            label = _primary_host_label(exp)
            if label:
                unmatched_hosts_set.add(label)

    compound_risks.sort(key=lambda r: (-r.risk_level.rank, r.target_id, r.risk_id))

    return CorrelationSummary(
        aegisinfra_sources=sources,
        matched_targets=matched_targets,
        unmatched_exposure_hosts=sorted(unmatched_hosts_set),
        compound_risks=compound_risks,
    )
