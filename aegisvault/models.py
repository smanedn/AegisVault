"""Canonical data models for AegisVault."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def isoformat_utc(dt: datetime | None) -> str | None:
    """Serialize a datetime to ISO-8601 UTC string with 'Z' suffix."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def parse_timestamp(value: str | int | float | None) -> datetime | None:
    """Parse ISO-8601 strings or UNIX timestamps into timezone-aware UTC datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    raw = str(value).strip()
    if not raw:
        return None
    # Numeric string (UNIX epoch)
    if raw.isdigit():
        return parse_timestamp(int(raw))
    # Handle trailing 'Z' and fractional seconds > 6 digits (e.g. restic nanoseconds)
    normalized = raw
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    if "." in normalized:
        head, tail = normalized.split(".", 1)
        # Split timezone offset if present
        tz_idx = -1
        for sep in ("+", "-"):
            idx = tail.find(sep)
            if idx != -1:
                tz_idx = idx
                break
        if tz_idx != -1:
            frac = tail[:tz_idx]
            tz_part = tail[tz_idx:]
        else:
            frac = tail
            tz_part = ""
        digits = "".join(ch for ch in frac if ch.isdigit())
        if len(digits) > 6:
            digits = digits[:6]
        normalized = f"{head}.{digits}{tz_part}"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        for fmt in (
            "%Y-%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%a, %Y-%m-%d %H:%M:%S",
        ):
            try:
                dt = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def penalty(self) -> int:
        return {
            Severity.CRITICAL: 28,
            Severity.HIGH: 16,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        try:
            return cls(value.strip().lower())
        except ValueError as exc:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"Invalid severity '{value}'. Expected one of: {valid}") from exc


class BackendType(str, Enum):
    RESTIC = "restic"
    BORG = "borg"
    PBS = "pbs"
    RSYNC = "rsync"

    @classmethod
    def from_str(cls, value: str) -> "BackendType":
        normalized = value.strip().lower()
        aliases = {
            "proxmox-backup-server": "pbs",
            "proxmox_backup_server": "pbs",
            "proxmox": "pbs",
            "borgbackup": "borg",
        }
        normalized = aliases.get(normalized, normalized)
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(b.value for b in cls)
            raise ValueError(f"Unsupported backend '{value}'. Expected one of: {valid}") from exc


class RuleCategory(str, Enum):
    FRESHNESS = "freshness"
    ENCRYPTION = "encryption"
    COLOCATION = "colocation"
    RETENTION = "retention"
    RESTORE = "restore"
    COLLECTION = "collection"
    COMPOUND = "compound"


class EncryptionStatus(str, Enum):
    ENCRYPTED = "encrypted"
    AUTHENTICATED_ONLY = "authenticated_only"
    UNENCRYPTED = "unencrypted"
    UNKNOWN = "unknown"


@dataclass
class RetentionPolicy:
    configured: bool = False
    destructive_mirror: bool = False
    keep_last: int | None = None
    keep_hourly: int | None = None
    keep_daily: int | None = None
    keep_weekly: int | None = None
    keep_monthly: int | None = None
    keep_yearly: int | None = None
    mechanism: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def has_multi_tier_retention(self) -> bool:
        """Return True if retention keeps more than a single point-in-time snapshot."""
        if self.keep_weekly and self.keep_weekly > 0:
            return True
        if self.keep_monthly and self.keep_monthly > 0:
            return True
        if self.keep_yearly and self.keep_yearly > 0:
            return True
        if self.keep_daily and self.keep_daily >= 7:
            return True
        if self.keep_last and self.keep_last >= 7:
            return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "configured": self.configured,
            "destructive_mirror": self.destructive_mirror,
            "keep_last": self.keep_last,
            "keep_hourly": self.keep_hourly,
            "keep_daily": self.keep_daily,
            "keep_weekly": self.keep_weekly,
            "keep_monthly": self.keep_monthly,
            "keep_yearly": self.keep_yearly,
            "mechanism": self.mechanism,
            "details": self.details,
        }


@dataclass
class SnapshotSummary:
    snapshot_id: str
    timestamp: datetime
    hostname: str = ""
    paths: list[str] = field(default_factory=list)
    encrypted: bool | None = None
    crypt_mode: str = ""
    verified: bool | None = None
    verification_state: str = ""
    verification_time: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "timestamp": isoformat_utc(self.timestamp),
            "hostname": self.hostname,
            "paths": self.paths,
            "encrypted": self.encrypted,
            "crypt_mode": self.crypt_mode,
            "verified": self.verified,
            "verification_state": self.verification_state,
            "verification_time": isoformat_utc(self.verification_time),
        }


@dataclass
class RestoreDrillRecord:
    record_id: str
    target_id: str
    backend: str
    timestamp: datetime
    snapshot_id: str
    drill_type: str  # "full_restore_drill" | "canary_restore" | "integrity_check_only"
    status: str  # "passed" | "failed"
    files_verified: int = 0
    bytes_restored: int = 0
    rto_seconds: float = 0.0
    checksum_verified: bool = False
    notes: str = ""
    prev_hash: str = ""
    record_hash: str = ""

    def payload_for_hash(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "target_id": self.target_id,
            "backend": self.backend,
            "timestamp": isoformat_utc(self.timestamp),
            "snapshot_id": self.snapshot_id,
            "drill_type": self.drill_type,
            "status": self.status,
            "files_verified": self.files_verified,
            "bytes_restored": self.bytes_restored,
            "rto_seconds": round(float(self.rto_seconds), 4),
            "checksum_verified": self.checksum_verified,
            "notes": self.notes,
            "prev_hash": self.prev_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.payload_for_hash()
        data["record_hash"] = self.record_hash
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RestoreDrillRecord":
        ts = parse_timestamp(data.get("timestamp"))
        if ts is None:
            raise ValueError(f"Invalid timestamp in RestoreDrillRecord: {data.get('timestamp')}")
        return cls(
            record_id=str(data["record_id"]),
            target_id=str(data["target_id"]),
            backend=str(data["backend"]),
            timestamp=ts,
            snapshot_id=str(data.get("snapshot_id", "")),
            drill_type=str(data.get("drill_type", "canary_restore")),
            status=str(data.get("status", "failed")),
            files_verified=int(data.get("files_verified", 0)),
            bytes_restored=int(data.get("bytes_restored", 0)),
            rto_seconds=float(data.get("rto_seconds", 0.0)),
            checksum_verified=bool(data.get("checksum_verified", False)),
            notes=str(data.get("notes", "")),
            prev_hash=str(data.get("prev_hash", "")),
            record_hash=str(data.get("record_hash", "")),
        )


@dataclass
class ThresholdsConfig:
    warn_age_hours: float = 24.0
    high_age_hours: float = 72.0
    critical_age_hours: float = 168.0
    restore_max_age_days: int = 90
    verify_max_age_days: int = 30


@dataclass
class RestoreConfig:
    canary_path: str = ""
    expected_sha256: str = ""
    expected_content: str = ""
    sample_file_limit: int = 5
    timeout_seconds: int = 300


@dataclass
class BackupTargetConfig:
    id: str
    name: str
    backend: BackendType
    mode: str = "offline"  # "live" | "offline"
    asset_id: str = ""
    hostname: str = ""
    host_aliases: list[str] = field(default_factory=list)
    environment: str = "production"
    criticality: str = "high"
    source_paths: list[str] = field(default_factory=list)
    source_host: str = ""
    source_device: str = ""
    source_mount: str = ""
    repository: str = ""
    target_host: str = ""
    target_device: str = ""
    target_mount: str = ""
    offsite_copy: bool | None = None
    encrypted_at_rest: bool | None = None
    bundle_path: str = ""
    options: dict[str, Any] = field(default_factory=dict)
    thresholds: ThresholdsConfig = field(default_factory=ThresholdsConfig)
    restore: RestoreConfig = field(default_factory=RestoreConfig)


@dataclass
class NotificationConfig:
    id: str
    type: str  # "discord" | "slack" | "ntfy" | "gotify" | "telegram" | "webhook" | "smtp"
    enabled: bool = True
    on: str = "failure"  # "always" | "failure" | "regression" | "resolved"
    min_severity: Severity = Severity.HIGH
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExposureFindingRef:
    category: str
    target: str
    title: str
    severity: Severity
    source_hostname: str
    description: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "target": self.target,
            "title": self.title,
            "severity": self.severity.value,
            "source_hostname": self.source_hostname,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass
class CompoundRisk:
    risk_id: str
    title: str
    asset_id: str
    hostname: str
    target_id: str
    target_name: str
    risk_level: Severity
    exposure_severity: Severity
    exposure_count: int
    exposure_highlights: list[str]
    resilience_score: int
    resilience_grade: str
    resilience_gaps: list[str]
    summary: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_id": self.risk_id,
            "title": self.title,
            "asset_id": self.asset_id,
            "hostname": self.hostname,
            "target_id": self.target_id,
            "target_name": self.target_name,
            "risk_level": self.risk_level.value,
            "exposure_severity": self.exposure_severity.value,
            "exposure_count": self.exposure_count,
            "exposure_highlights": list(self.exposure_highlights),
            "resilience_score": self.resilience_score,
            "resilience_grade": self.resilience_grade,
            "resilience_gaps": list(self.resilience_gaps),
            "summary": self.summary,
            "remediation": self.remediation,
        }


@dataclass
class CorrelationSummary:
    aegisinfra_sources: list[str] = field(default_factory=list)
    matched_targets: int = 0
    unmatched_exposure_hosts: list[str] = field(default_factory=list)
    compound_risks: list[CompoundRisk] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "aegisinfra_sources": list(self.aegisinfra_sources),
            "matched_targets": self.matched_targets,
            "unmatched_exposure_hosts": list(self.unmatched_exposure_hosts),
            "compound_risks": [r.to_dict() for r in self.compound_risks],
        }


@dataclass
class AuditDrift:
    previous_run_at: str
    previous_score: int
    score_delta: int
    previous_grade: str
    new_findings: list[dict[str, Any]] = field(default_factory=list)
    resolved_findings: list[dict[str, Any]] = field(default_factory=list)
    worsened_findings: list[dict[str, Any]] = field(default_factory=list)
    target_deltas: dict[str, int] = field(default_factory=dict)
    regressed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "previous_run_at": self.previous_run_at,
            "previous_score": self.previous_score,
            "score_delta": self.score_delta,
            "previous_grade": self.previous_grade,
            "new_findings": list(self.new_findings),
            "resolved_findings": list(self.resolved_findings),
            "worsened_findings": list(self.worsened_findings),
            "target_deltas": dict(self.target_deltas),
            "regressed": self.regressed,
        }


@dataclass
class AuditConfig:
    ledger_path: str = ".aegisvault/restore-ledger.json"
    history_path: str = ".aegisvault/audit-history.jsonl"
    record_history: bool = False
    history_max_entries: int = 200
    aegisinfra_reports: list[str] = field(default_factory=list)
    notifications: list[NotificationConfig] = field(default_factory=list)
    default_fail_on: Severity = Severity.HIGH
    thresholds: ThresholdsConfig = field(default_factory=ThresholdsConfig)
    targets: list[BackupTargetConfig] = field(default_factory=list)
    base_dir: str = "."


@dataclass
class BackupEvidence:
    target: BackupTargetConfig
    collected_at: datetime = field(default_factory=utc_now)
    collection_errors: list[str] = field(default_factory=list)
    snapshots: list[SnapshotSummary] = field(default_factory=list)
    latest_snapshot_at: datetime | None = None
    latest_snapshot_id: str = ""
    last_job_status: str = "unknown"  # "ok" | "failed" | "unknown"
    last_job_error: str = ""
    encryption_status: EncryptionStatus = EncryptionStatus.UNKNOWN
    encryption_mode: str = ""
    encryption_details: str = ""
    transport_encrypted: bool | None = None
    transport_protocol: str = ""
    credential_issues: list[str] = field(default_factory=list)
    source_host: str = ""
    target_host: str = ""
    source_device: str = ""
    target_device: str = ""
    source_mount: str = ""
    target_mount: str = ""
    same_host: bool | None = None
    same_disk: bool | None = None
    offsite_present: bool | None = None
    retention: RetentionPolicy = field(default_factory=RetentionPolicy)
    last_integrity_check_at: datetime | None = None
    last_integrity_check_status: str = "unknown"
    restore_records: list[RestoreDrillRecord] = field(default_factory=list)
    raw_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    title: str
    category: RuleCategory
    severity: Severity
    target_id: str
    target_name: str
    backend: str
    asset_id: str
    hostname: str
    environment: str
    message: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category.value,
            "severity": self.severity.value,
            "target_id": self.target_id,
            "target_name": self.target_name,
            "backend": self.backend,
            "asset_id": self.asset_id,
            "hostname": self.hostname,
            "environment": self.environment,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass
class TargetAuditResult:
    target_id: str
    target_name: str
    backend: str
    asset_id: str
    hostname: str
    environment: str
    criticality: str
    resilience_score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "target_name": self.target_name,
            "backend": self.backend,
            "asset_id": self.asset_id,
            "hostname": self.hostname,
            "environment": self.environment,
            "criticality": self.criticality,
            "resilience_score": self.resilience_score,
            "grade": self.grade,
            "finding_count": len(self.findings),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class AuditReport:
    schema_version: str
    tool: str
    tool_version: str
    domain: str
    generated_at: datetime
    resilience_score: int
    grade: str
    targets_audited: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    targets: list[TargetAuditResult]
    findings: list[Finding]
    ledger_valid: bool | None = None
    ledger_errors: list[str] = field(default_factory=list)
    correlation: CorrelationSummary | None = None
    drift: AuditDrift | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "domain": self.domain,
            "generated_at": isoformat_utc(self.generated_at),
            "resilience_score": self.resilience_score,
            "grade": self.grade,
            "targets_audited": self.targets_audited,
            "severity_counts": self.severity_counts,
            "category_counts": self.category_counts,
            "ledger_valid": self.ledger_valid,
            "ledger_errors": self.ledger_errors,
            "correlation": self.correlation.to_dict() if self.correlation else None,
            "drift": self.drift.to_dict() if self.drift else None,
            "targets": [t.to_dict() for t in self.targets],
            "findings": [f.to_dict() for f in self.findings],
        }
