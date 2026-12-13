"""TOML configuration loader and validator using Python stdlib tomllib."""

from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path
from typing import Any

from .models import (
    AuditConfig,
    BackendType,
    BackupTargetConfig,
    NotificationConfig,
    RestoreConfig,
    Severity,
    ThresholdsConfig,
)

VALID_NOTIFICATION_TYPES = ("discord", "slack", "ntfy", "gotify", "telegram", "webhook", "smtp")
VALID_NOTIFICATION_TRIGGERS = ("always", "failure", "regression", "resolved")


EXAMPLE_CONFIG_TOML = """# AegisVault — Backup Auditor Configuration
# Zero-dependency configuration in TOML format (parsed with Python stdlib tomllib).

[audit]
ledger_path = ".aegisvault/restore-ledger.json"
history_path = ".aegisvault/audit-history.jsonl"
record_history = true
history_max_entries = 200
default_fail_on = "high"
# aegisinfra_reports = ["aegisinfra-report.json"]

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

# Optional notifications (secrets read from environment variables)
# [[notifications]]
# id = "ops-discord"
# type = "discord"
# enabled = true
# on = "failure"       # "always" | "failure" | "regression" | "resolved"
# min_severity = "high"
#
# [notifications.options]
# url_env = "AEGISVAULT_DISCORD_WEBHOOK"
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
    history_raw = str(audit_section.get("history_path", ".aegisvault/audit-history.jsonl"))
    history_path = str(resolve_path(history_raw, base_dir))
    record_history = bool(audit_section.get("record_history", False))
    history_max_entries = max(1, int(audit_section.get("history_max_entries", 200)))
    raw_ai_reports = audit_section.get("aegisinfra_reports", [])
    if isinstance(raw_ai_reports, str):
        raw_ai_reports = [raw_ai_reports]
    aegisinfra_reports = [str(resolve_path(str(p), base_dir)) for p in raw_ai_reports if str(p).strip()]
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

        host_aliases = entry.get("host_aliases", [])
        if isinstance(host_aliases, str):
            host_aliases = [host_aliases]

        target = BackupTargetConfig(
            id=target_id,
            name=str(entry.get("name", target_id)),
            backend=backend,
            mode=mode,
            asset_id=str(entry.get("asset_id", target_id)),
            hostname=hostname,
            host_aliases=[str(a).strip() for a in host_aliases if str(a).strip()],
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

    notifications: list[NotificationConfig] = []
    raw_notifications = raw.get("notifications", [])
    if isinstance(raw_notifications, list):
        seen_notif_ids: set[str] = set()
        reserved_notif_keys = {"id", "type", "enabled", "on", "min_severity", "options"}
        for idx, n_entry in enumerate(raw_notifications):
            if not isinstance(n_entry, dict):
                raise ValueError(f"Notification entry #{idx + 1} must be a TOML table.")
            nid = str(n_entry.get("id", "")).strip()
            if not nid:
                raise ValueError(f"Notification entry #{idx + 1} is missing required field 'id'.")
            if nid in seen_notif_ids:
                raise ValueError(f"Duplicate notification id '{nid}' in configuration.")
            seen_notif_ids.add(nid)

            ntype = str(n_entry.get("type", "")).strip().lower()
            if ntype not in VALID_NOTIFICATION_TYPES:
                valid_t = ", ".join(VALID_NOTIFICATION_TYPES)
                raise ValueError(f"Notification '{nid}' has unsupported type '{ntype}'. Expected one of: {valid_t}")

            trigger = str(n_entry.get("on", "failure")).strip().lower()
            if trigger not in VALID_NOTIFICATION_TRIGGERS:
                valid_on = ", ".join(VALID_NOTIFICATION_TRIGGERS)
                raise ValueError(f"Notification '{nid}' has invalid 'on' trigger '{trigger}'. Expected one of: {valid_on}")

            min_sev = Severity.from_str(str(n_entry.get("min_severity", "high")))
            opts = dict(n_entry.get("options", {})) if isinstance(n_entry.get("options"), dict) else {}
            for k, v in n_entry.items():
                if k not in reserved_notif_keys and k not in opts:
                    opts[k] = v

            notifications.append(
                NotificationConfig(
                    id=nid,
                    type=ntype,
                    enabled=bool(n_entry.get("enabled", True)),
                    on=trigger,
                    min_severity=min_sev,
                    options=opts,
                )
            )

    return AuditConfig(
        ledger_path=ledger_path,
        history_path=history_path,
        record_history=record_history,
        history_max_entries=history_max_entries,
        aegisinfra_reports=aegisinfra_reports,
        notifications=notifications,
        default_fail_on=default_fail_on,
        thresholds=default_thresholds,
        targets=targets,
        base_dir=str(base_dir),
    )


def _toml_value(val: Any) -> str:
    """Serialize a Python primitive or list to a valid TOML value literal."""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if val.is_integer():
            return str(int(val))
        return repr(val)
    if isinstance(val, str):
        return json.dumps(val)
    if isinstance(val, list):
        return "[" + ", ".join(_toml_value(item) for item in val) + "]"
    return json.dumps(str(val))


def _relative_or_original(path_str: str, base_dir: Path | None) -> str:
    if not path_str or base_dir is None:
        return path_str
    try:
        rel = Path(path_str).resolve().relative_to(base_dir.resolve())
        return rel.as_posix()
    except (OSError, ValueError):
        return path_str


def dump_config_toml(config: AuditConfig, *, relative_to: Path | None = None) -> str:
    """Serialize an AuditConfig object into clean, deterministic TOML."""
    lines: list[str] = [
        "# AegisVault — Backup Auditor Configuration",
        "# Generated by AegisVault Configuration UI",
        "",
        "[audit]",
        f"ledger_path = {_toml_value(_relative_or_original(config.ledger_path, relative_to))}",
        f"history_path = {_toml_value(_relative_or_original(config.history_path, relative_to))}",
        f"record_history = {_toml_value(config.record_history)}",
        f"history_max_entries = {_toml_value(config.history_max_entries)}",
        f"default_fail_on = {_toml_value(config.default_fail_on.value)}",
    ]
    if config.aegisinfra_reports:
        rel_reports = [_relative_or_original(p, relative_to) for p in config.aegisinfra_reports]
        lines.append(f"aegisinfra_reports = {_toml_value(rel_reports)}")
    lines.extend([
        "",
        "[thresholds]",
        f"warn_age_hours = {_toml_value(config.thresholds.warn_age_hours)}",
        f"high_age_hours = {_toml_value(config.thresholds.high_age_hours)}",
        f"critical_age_hours = {_toml_value(config.thresholds.critical_age_hours)}",
        f"restore_max_age_days = {_toml_value(config.thresholds.restore_max_age_days)}",
        f"verify_max_age_days = {_toml_value(config.thresholds.verify_max_age_days)}",
    ])

    for t in config.targets:
        lines.append("")
        lines.append("[[targets]]")
        lines.append(f"id = {_toml_value(t.id)}")
        lines.append(f"name = {_toml_value(t.name)}")
        lines.append(f"backend = {_toml_value(t.backend.value)}")
        lines.append(f"mode = {_toml_value(t.mode)}")
        if t.asset_id:
            lines.append(f"asset_id = {_toml_value(t.asset_id)}")
        if t.hostname:
            lines.append(f"hostname = {_toml_value(t.hostname)}")
        if t.host_aliases:
            lines.append(f"host_aliases = {_toml_value(t.host_aliases)}")
        if t.environment:
            lines.append(f"environment = {_toml_value(t.environment)}")
        if t.criticality:
            lines.append(f"criticality = {_toml_value(t.criticality)}")
        if t.source_host:
            lines.append(f"source_host = {_toml_value(t.source_host)}")
        if t.source_paths:
            lines.append(f"source_paths = {_toml_value(t.source_paths)}")
        if t.source_device:
            lines.append(f"source_device = {_toml_value(t.source_device)}")
        if t.source_mount:
            lines.append(f"source_mount = {_toml_value(t.source_mount)}")
        if t.repository:
            lines.append(f"repository = {_toml_value(t.repository)}")
        if t.target_host:
            lines.append(f"target_host = {_toml_value(t.target_host)}")
        if t.target_device:
            lines.append(f"target_device = {_toml_value(t.target_device)}")
        if t.target_mount:
            lines.append(f"target_mount = {_toml_value(t.target_mount)}")
        if t.offsite_copy is not None:
            lines.append(f"offsite_copy = {_toml_value(t.offsite_copy)}")
        if t.encrypted_at_rest is not None:
            lines.append(f"encrypted_at_rest = {_toml_value(t.encrypted_at_rest)}")
        if t.bundle_path:
            lines.append(
                f"bundle_path = {_toml_value(_relative_or_original(t.bundle_path, relative_to))}"
            )

        # Target-specific threshold overrides (emit only if different from global defaults)
        overrides: list[tuple[str, Any]] = []
        for field_name in (
            "warn_age_hours",
            "high_age_hours",
            "critical_age_hours",
            "restore_max_age_days",
            "verify_max_age_days",
        ):
            t_val = getattr(t.thresholds, field_name)
            g_val = getattr(config.thresholds, field_name)
            if t_val != g_val:
                overrides.append((field_name, t_val))
        if overrides:
            lines.append("")
            lines.append("[targets.thresholds]")
            for k, v in overrides:
                lines.append(f"{k} = {_toml_value(v)}")

        # Backend options
        clean_opts = {
            k: v
            for k, v in t.options.items()
            if v is not None and v != "" and v != []
        }
        if clean_opts:
            lines.append("")
            lines.append("[targets.options]")
            for k in sorted(clean_opts):
                val = clean_opts[k]
                if k in ("job_files", "log_files", "config_files") and isinstance(val, list):
                    val = [_relative_or_original(str(p), relative_to) for p in val]
                elif k in ("pbs_ca_file", "password_file", "mock_restore_source") and isinstance(val, str):
                    if not val.startswith("/"):
                        val = _relative_or_original(val, relative_to)
                lines.append(f"{k} = {_toml_value(val)}")

        # Restore drill configuration
        r = t.restore
        has_restore = bool(
            r.canary_path
            or r.expected_sha256
            or r.expected_content
            or r.sample_file_limit != 5
            or r.timeout_seconds != 300
        )
        if has_restore:
            lines.append("")
            lines.append("[targets.restore]")
            if r.canary_path:
                lines.append(f"canary_path = {_toml_value(r.canary_path)}")
            if r.expected_sha256:
                lines.append(f"expected_sha256 = {_toml_value(r.expected_sha256)}")
            if r.expected_content:
                lines.append(f"expected_content = {_toml_value(r.expected_content)}")
            if r.sample_file_limit != 5:
                lines.append(f"sample_file_limit = {_toml_value(r.sample_file_limit)}")
            if r.timeout_seconds != 300:
                lines.append(f"timeout_seconds = {_toml_value(r.timeout_seconds)}")

    for n in config.notifications:
        lines.append("")
        lines.append("[[notifications]]")
        lines.append(f"id = {_toml_value(n.id)}")
        lines.append(f"type = {_toml_value(n.type)}")
        lines.append(f"enabled = {_toml_value(n.enabled)}")
        lines.append(f"on = {_toml_value(n.on)}")
        lines.append(f"min_severity = {_toml_value(n.min_severity.value)}")
        clean_n_opts = {k: v for k, v in n.options.items() if v is not None and v != "" and v != []}
        if clean_n_opts:
            lines.append("")
            lines.append("[notifications.options]")
            for k in sorted(clean_n_opts):
                lines.append(f"{k} = {_toml_value(clean_n_opts[k])}")

    return "\n".join(lines) + "\n"


def save_config(config: AuditConfig, config_path: str | Path) -> Path:
    """Persist an AuditConfig to a TOML file atomically."""
    target_path = Path(config_path).resolve()
    target_path.parent.mkdir(parents=True, exist_ok=True)
    content = dump_config_toml(config, relative_to=target_path.parent)
    tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, target_path)
    return target_path

