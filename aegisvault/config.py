"""TOML configuration loader and validator using Python stdlib tomllib."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from .models import (
    AuditConfig,
    BackendType,
    BackupTargetConfig,
    RestoreConfig,
    Severity,
    ThresholdsConfig,
)


EXAMPLE_CONFIG_TOML = """# AegisVault — Backup Auditor Configuration
# Zero-dependency configuration in TOML format (parsed with Python stdlib tomllib).

[audit]
ledger_path = ".aegisvault/restore-ledger.json"
default_fail_on = "high"

[thresholds]
warn_age_hours = 24
high_age_hours = 72
critical_age_hours = 168
restore_max_age_days = 90
verify_max_age_days = 30

[[targets]]
id = "app-restic-s3"
name = "App Server Restic Off-site"
backend = "restic"
mode = "live" # "live" | "offline"
asset_id = "asset-app-01"
hostname = "app-01.internal"
environment = "production"
criticality = "critical"
source_host = "app-01.internal"
source_paths = ["/srv/app", "/etc"]
source_device = "/dev/nvme0n1p2"
source_mount = "/"
repository = "s3:s3.eu-central-1.amazonaws.com/org-backups/app-01"
target_host = "s3.eu-central-1.amazonaws.com"
offsite_copy = true

[targets.options]
password_env = "RESTIC_PASSWORD"
job_files = ["/etc/systemd/system/restic-backup.service", "/etc/cron.d/restic-prune"]

[targets.restore]
canary_path = "/srv/app/canary.txt"
expected_content = "aegisvault-canary-ok"

[[targets]]
id = "db-borg-nas"
name = "Postgres BorgBackup on NAS"
backend = "borg"
mode = "live"
asset_id = "asset-db-01"
hostname = "db-01.internal"
environment = "production"
criticality = "critical"
source_host = "db-01.internal"
source_paths = ["/var/backups/postgres"]
source_device = "/dev/sda1"
repository = "ssh://borg@nas-01.internal:22/volume1/borg/db-01"
target_host = "nas-01.internal"

[targets.options]
job_files = ["/etc/borgmatic/config.yaml", "/etc/cron.d/borg-db"]

[[targets]]
id = "pve-pbs-prod"
name = "Proxmox Backup Server Datastore"
backend = "pbs"
mode = "live"
asset_id = "asset-pve-cluster"
hostname = "pve-01.internal"
environment = "production"
criticality = "critical"
source_host = "pve-01.internal"
source_device = "rpool"
repository = "pbs-01.internal:8007/prod-datastore"
target_host = "pbs-01.internal"

[targets.options]
pbs_url = "https://pbs-01.internal:8007"
pbs_datastore = "prod-datastore"
pbs_token_id = "audit@pbs!aegisvault"
pbs_token_secret_env = "PBS_API_SECRET"
pbs_insecure = false

[[targets]]
id = "files-rsync-offsite"
name = "Media & Docs Rsync Snapshot"
backend = "rsync"
mode = "live"
asset_id = "asset-files-01"
hostname = "files-01.internal"
environment = "production"
criticality = "medium"
source_host = "files-01.internal"
source_paths = ["/srv/shares"]
source_device = "/dev/sdb1"
repository = "backup@offsite-01.internal:/mnt/encrypted-vault/files-01"
target_host = "offsite-01.internal"
encrypted_at_rest = true

[targets.options]
job_files = ["/etc/cron.d/rsync-files"]
log_files = ["/var/log/rsync-files.log"]
"""


def _parse_thresholds(raw: dict[str, Any] | None, defaults: ThresholdsConfig) -> ThresholdsConfig:
    if not raw:
        return ThresholdsConfig(
            warn_age_hours=defaults.warn_age_hours,
            high_age_hours=defaults.high_age_hours,
            critical_age_hours=defaults.critical_age_hours,
            restore_max_age_days=defaults.restore_max_age_days,
            verify_max_age_days=defaults.verify_max_age_days,
        )
    return ThresholdsConfig(
        warn_age_hours=float(raw.get("warn_age_hours", defaults.warn_age_hours)),
        high_age_hours=float(raw.get("high_age_hours", defaults.high_age_hours)),
        critical_age_hours=float(raw.get("critical_age_hours", defaults.critical_age_hours)),
        restore_max_age_days=int(raw.get("restore_max_age_days", defaults.restore_max_age_days)),
        verify_max_age_days=int(raw.get("verify_max_age_days", defaults.verify_max_age_days)),
    )


def _parse_restore(raw: dict[str, Any] | None) -> RestoreConfig:
    if not raw:
        return RestoreConfig()
    return RestoreConfig(
        canary_path=str(raw.get("canary_path", "")),
        expected_sha256=str(raw.get("expected_sha256", "")),
        expected_content=str(raw.get("expected_content", "")),
        sample_file_limit=int(raw.get("sample_file_limit", 5)),
        timeout_seconds=int(raw.get("timeout_seconds", 300)),
    )


def resolve_path(path_str: str, base_dir: Path) -> Path:
    """Resolve a path relative to config base_dir unless already absolute."""
    p = Path(path_str)
    if p.is_absolute():
        return p
    return (base_dir / p).resolve()


def load_config(config_path: str | Path) -> AuditConfig:
    """Load and validate an AegisVault TOML configuration file."""
    path = Path(config_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    with path.open("rb") as fh:
        raw = tomllib.load(fh)

    base_dir = path.parent
    audit_section = raw.get("audit", {})
    default_thresholds = _parse_thresholds(raw.get("thresholds"), ThresholdsConfig())

    ledger_raw = str(audit_section.get("ledger_path", ".aegisvault/restore-ledger.json"))
    ledger_path = str(resolve_path(ledger_raw, base_dir))
    default_fail_on = Severity.from_str(str(audit_section.get("default_fail_on", "high")))

    raw_targets = raw.get("targets", [])
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError("Configuration must define at least one [[targets]] entry.")

    seen_ids: set[str] = set()
    targets: list[BackupTargetConfig] = []

    for idx, entry in enumerate(raw_targets):
        if not isinstance(entry, dict):
            raise ValueError(f"Target entry #{idx + 1} must be a TOML table.")
        target_id = str(entry.get("id", "")).strip()
        if not target_id:
            raise ValueError(f"Target entry #{idx + 1} is missing required field 'id'.")
        if target_id in seen_ids:
            raise ValueError(f"Duplicate target id '{target_id}' in configuration.")
        seen_ids.add(target_id)

        backend_raw = entry.get("backend")
        if not backend_raw:
            raise ValueError(f"Target '{target_id}' is missing required field 'backend'.")
        backend = BackendType.from_str(str(backend_raw))

        mode = str(entry.get("mode", "offline")).strip().lower()
        if mode not in ("live", "offline"):
            raise ValueError(f"Target '{target_id}' has invalid mode '{mode}'. Expected 'live' or 'offline'.")

        bundle_raw = str(entry.get("bundle_path", "")).strip()
        bundle_path = str(resolve_path(bundle_raw, base_dir)) if bundle_raw else ""

        hostname = str(entry.get("hostname", "")).strip()
        source_host = str(entry.get("source_host", hostname)).strip()
        if not hostname and source_host:
            hostname = source_host

        options = dict(entry.get("options", {}))
        # Resolve relative file lists inside options when present
        for opt_key in ("job_files", "log_files", "config_files"):
            if opt_key in options and isinstance(options[opt_key], list):
                options[opt_key] = [str(resolve_path(str(p), base_dir)) for p in options[opt_key]]
        for single_path_key in ("pbs_ca_file", "password_file", "mock_restore_source"):
            if single_path_key in options and options[single_path_key]:
                val = str(options[single_path_key])
                # Preserve obvious Unix absolute paths when auditing remote configs on Windows
                if not val.startswith("/"):
                    options[single_path_key] = str(resolve_path(val, base_dir))

        source_paths = entry.get("source_paths", [])
        if isinstance(source_paths, str):
            source_paths = [source_paths]

        target = BackupTargetConfig(
            id=target_id,
            name=str(entry.get("name", target_id)),
            backend=backend,
            mode=mode,
            asset_id=str(entry.get("asset_id", target_id)),
            hostname=hostname,
            environment=str(entry.get("environment", "production")),
            criticality=str(entry.get("criticality", "high")).lower(),
            source_paths=[str(p) for p in source_paths],
            source_host=source_host,
            source_device=str(entry.get("source_device", "")).strip(),
            source_mount=str(entry.get("source_mount", "")).strip(),
            repository=str(entry.get("repository", "")).strip(),
            target_host=str(entry.get("target_host", "")).strip(),
            target_device=str(entry.get("target_device", "")).strip(),
            target_mount=str(entry.get("target_mount", "")).strip(),
            offsite_copy=entry.get("offsite_copy") if "offsite_copy" in entry else None,
            encrypted_at_rest=entry.get("encrypted_at_rest") if "encrypted_at_rest" in entry else None,
            bundle_path=bundle_path,
            options=options,
            thresholds=_parse_thresholds(entry.get("thresholds"), default_thresholds),
            restore=_parse_restore(entry.get("restore")),
        )
        targets.append(target)

    return AuditConfig(
        ledger_path=ledger_path,
        default_fail_on=default_fail_on,
        thresholds=default_thresholds,
        targets=targets,
        base_dir=str(base_dir),
    )
