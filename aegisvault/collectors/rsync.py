"""Rsync backup collector (scripts, cron, systemd, rsnapshot, logs, and target metadata)."""

from __future__ import annotations

import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..models import (
    BackupEvidence,
    BackupTargetConfig,
    EncryptionStatus,
    RetentionPolicy,
    SnapshotSummary,
    parse_timestamp,
)
from .base import (
    BaseCollector,
    evaluate_colocation,
    load_json_if_exists,
    parse_repository_location,
    parse_retention_flags,
    read_text_files,
    scan_credential_issues,
)

_RSYNC_CMD_RE = re.compile(r"(?:^|[;&|]\s*|ExecStart\s*=\s*)(?:/usr/bin/|/bin/)?rsync\s+([^\n]+)", re.MULTILINE)
_TIMESTAMP_LINE_RE = re.compile(
    r"(\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)


def _extract_rsync_endpoints(command_args: str) -> tuple[str, str, list[str]]:
    """Parse an rsync argument string into (source, destination, flags)."""
    try:
        tokens = shlex.split(command_args)
    except ValueError:
        tokens = command_args.split()

    flags: list[str] = []
    positionals: list[str] = []
    skip_next = False
    options_with_value = {
        "-e", "--rsh", "--link-dest", "--backup-dir", "--exclude", "--exclude-from",
        "--include", "--include-from", "--log-file", "--password-file", "--bwlimit",
        "--port", "--chmod", "--chown", "--suffix", "--filter", "-f",
    }

    for tok in tokens:
        if skip_next:
            flags.append(tok)
            skip_next = False
            continue
        if tok in ("&&", "||", ";", "|"):
            break
        if tok.startswith(">") or tok.startswith("2>"):
            break
        if tok.startswith("-"):
            flags.append(tok)
            if tok in options_with_value:
                skip_next = True
        else:
            positionals.append(tok)

    if len(positionals) >= 2:
        return positionals[0], positionals[-1], flags
    if len(positionals) == 1:
        return "", positionals[0], flags
    return "", "", flags


class RsyncCollector(BaseCollector):
    """Collects freshness, transport/at-rest encryption, colocation, and retention evidence for rsync jobs."""

    def collect(self, target: BackupTargetConfig) -> BackupEvidence:
        evidence = BackupEvidence(target=target)
        bundle_dir = Path(target.bundle_path) if target.bundle_path else None
        metadata: dict[str, Any] = {}

        if target.mode == "offline":
            if not bundle_dir or not bundle_dir.is_dir():
                evidence.collection_errors.append(
                    f"Offline bundle directory not found: '{target.bundle_path}'"
                )
            else:
                meta = load_json_if_exists(bundle_dir / "metadata.json")
                if isinstance(meta, dict):
                    metadata = meta

        job_files = [str(p) for p in target.options.get("job_files", [])]
        texts = read_text_files(job_files, bundle_dir)

        explicit_cmd = str(target.options.get("rsync_command", "")).strip()
        if explicit_cmd:
            texts.insert(0, ("config:rsync_command", explicit_cmd))

        combined_jobs = "\n".join(content for _, content in texts)

        # Parse rsync commands from jobs/scripts
        dest_from_cmd = ""
        src_from_cmd = ""
        all_flags: list[str] = []
        for match in _RSYNC_CMD_RE.finditer(combined_jobs):
            src, dst, flags = _extract_rsync_endpoints(match.group(1))
            if src and not src_from_cmd:
                src_from_cmd = src
            if dst and not dest_from_cmd:
                dest_from_cmd = dst
            all_flags.extend(flags)

        effective_repo = target.repository or dest_from_cmd
        proto, inferred_host, transport_enc, repo_path = parse_repository_location(effective_repo)

        # Check explicit -e ssh or rsync:// inside flags/text
        if re.search(r"-e\s+['\"]?ssh\b|--rsh[=\s]+['\"]?ssh\b", combined_jobs):
            if proto != "local":
                proto = "ssh"
                transport_enc = True
        elif "rsync://" in combined_jobs or "::" in dest_from_cmd:
            proto = "rsync-daemon"
            transport_enc = False

        evidence.transport_protocol = proto
        evidence.transport_encrypted = transport_enc
        if not evidence.target_host and inferred_host:
            evidence.target_host = inferred_host
        if src_from_cmd and not target.source_paths:
            evidence.raw_metadata["inferred_source"] = src_from_cmd

        # Encryption at rest: rsync does NOT natively encrypt files at rest
        encrypted_at_rest = target.encrypted_at_rest
        if encrypted_at_rest is None and "encrypted_at_rest" in metadata:
            encrypted_at_rest = bool(metadata["encrypted_at_rest"])
        if encrypted_at_rest is True:
            enc_layer = str(metadata.get("encryption_layer") or target.options.get("encryption_layer") or "encrypted-filesystem")
            evidence.encryption_status = EncryptionStatus.ENCRYPTED
            evidence.encryption_mode = enc_layer
            evidence.encryption_details = f"Rsync destination is backed by an encrypted storage layer ({enc_layer})."
        else:
            evidence.encryption_status = EncryptionStatus.UNENCRYPTED
            evidence.encryption_mode = "none"
            evidence.encryption_details = (
                "Rsync stores files in plaintext and no destination at-rest encryption (LUKS/ZFS/gocryptfs) is verified."
            )

        # Retention / Versioning analysis
        self._analyze_retention(combined_jobs, all_flags, metadata, evidence)

        # Credential hygiene
        pw_file = str(target.options.get("password_file", ""))
        evidence.credential_issues.extend(scan_credential_issues(texts, password_file=pw_file))

        # Freshness from metadata, logs, or local directory mtime
        self._collect_freshness(target, bundle_dir, metadata, evidence)

        # Apply remaining metadata
        self._apply_metadata(metadata, evidence)
        evaluate_colocation(evidence, repo_protocol=proto, repo_path=repo_path)
        return evidence

    def _analyze_retention(
        self,
        combined_jobs: str,
        flags: list[str],
        metadata: dict[str, Any],
        evidence: BackupEvidence,
    ) -> None:
        flags_str = " ".join(flags) + "\n" + combined_jobs
        has_delete = bool(re.search(r"--delete(?:-before|-during|-delay|-after|-excluded)?\b", flags_str))
        has_link_dest = bool(re.search(r"--link-dest\b", flags_str))
        has_backup_dir = bool(re.search(r"--backup-dir\b", flags_str))
        has_rsnapshot = bool(re.search(r"^\s*retain\s+\w+\s+\d+", combined_jobs, re.MULTILINE | re.IGNORECASE))
        has_fs_snapshots = bool(
            metadata.get("filesystem_snapshots")
            or re.search(r"\b(?:zfs\s+snapshot|btrfs\s+subvolume\s+snapshot)\b", combined_jobs)
        )

        if has_rsnapshot:
            ret = parse_retention_flags(combined_jobs, mechanism="rsnapshot")
            ret.configured = True
            evidence.retention = ret
        elif has_link_dest or has_backup_dir or has_fs_snapshots:
            mech = (
                "rsync --link-dest"
                if has_link_dest
                else ("rsync --backup-dir" if has_backup_dir else "filesystem snapshots")
            )
            ret = parse_retention_flags(combined_jobs, mechanism=mech)
            ret.configured = True
            # Check metadata for retention counts if script uses custom rotation
            for key in ("keep_last", "keep_daily", "keep_weekly", "keep_monthly", "keep_yearly"):
                if key in metadata and getattr(ret, key) is None:
                    setattr(ret, key, int(metadata[key]))
            if not any(
                getattr(ret, k) is not None
                for k in ("keep_last", "keep_hourly", "keep_daily", "keep_weekly", "keep_monthly", "keep_yearly")
            ):
                # Default to noting rotation script/snapshots exist
                ret.details["versioned"] = True
            evidence.retention = ret
        elif has_delete:
            evidence.retention = RetentionPolicy(
                configured=False,
                destructive_mirror=True,
                mechanism="rsync --delete mirror (no versioning)",
                details={"delete_flag": True},
            )
        elif metadata.get("retention_configured"):
            ret = RetentionPolicy(configured=True, mechanism=str(metadata.get("retention_mechanism", "custom")))
            for key in ("keep_last", "keep_daily", "keep_weekly", "keep_monthly", "keep_yearly"):
                if key in metadata:
                    setattr(ret, key, int(metadata[key]))
            evidence.retention = ret
        else:
            evidence.retention = RetentionPolicy(
                configured=False,
                destructive_mirror=False,
                mechanism="plain rsync (no retention policy)",
            )

    def _collect_freshness(
        self,
        target: BackupTargetConfig,
        bundle_dir: Path | None,
        metadata: dict[str, Any],
        evidence: BackupEvidence,
    ) -> None:
        timestamps: list[tuple[datetime, str]] = []

        if metadata.get("last_backup_at"):
            ts = parse_timestamp(metadata["last_backup_at"])
            if ts:
                timestamps.append((ts, str(metadata.get("latest_snapshot_id", "rsync-latest"))))

        if isinstance(metadata.get("snapshots"), list):
            for idx, item in enumerate(metadata["snapshots"]):
                if isinstance(item, dict):
                    ts = parse_timestamp(item.get("timestamp") or item.get("time"))
                    if ts:
                        timestamps.append((ts, str(item.get("id", f"rsync-{idx}"))))

        log_files = [str(p) for p in target.options.get("log_files", [])]
        logs = read_text_files(log_files, bundle_dir, subdir_names=("logs",), extensions=(".log",))
        for _, log_text in logs:
            last_error_ts = None
            last_ok_ts = None
            for line in log_text.splitlines():
                m_ts = _TIMESTAMP_LINE_RE.search(line)
                line_ts = parse_timestamp(m_ts.group(1)) if m_ts else None
                if re.search(r"\brsync error\b|failed|exit code [1-9]", line, re.IGNORECASE):
                    if line_ts:
                        last_error_ts = line_ts
                    evidence.last_job_status = "failed"
                    evidence.last_job_error = line.strip()[:200]
                elif re.search(r"(?:sent \d+.*bytes\s+received|total size is|completed successfully|backup ok)", line, re.IGNORECASE):
                    if line_ts:
                        last_ok_ts = line_ts
                        timestamps.append((line_ts, f"rsync-log-{int(line_ts.timestamp())}"))
            if last_ok_ts and (last_error_ts is None or last_ok_ts >= last_error_ts):
                evidence.last_job_status = "ok"
                evidence.last_job_error = ""

        # Live local directory fallback (mtime of sentinel or directory)
        if not timestamps and target.mode == "live" and target.repository:
            repo_path = Path(target.repository)
            if repo_path.exists():
                mtime = datetime.fromtimestamp(repo_path.stat().st_mtime, tz=timezone.utc)
                timestamps.append((mtime, "rsync-local-mtime"))

        timestamps.sort(key=lambda pair: pair[0])
        enc_bool = evidence.encryption_status == EncryptionStatus.ENCRYPTED
        evidence.snapshots = [
            SnapshotSummary(
                snapshot_id=sid,
                timestamp=ts,
                hostname=target.source_host or target.hostname,
                encrypted=enc_bool,
                crypt_mode=evidence.encryption_mode,
            )
            for ts, sid in timestamps
        ]
        if evidence.snapshots:
            latest = evidence.snapshots[-1]
            evidence.latest_snapshot_at = latest.timestamp
            evidence.latest_snapshot_id = latest.snapshot_id

    def _apply_metadata(self, metadata: dict[str, Any], evidence: BackupEvidence) -> None:
        if not metadata:
            return
        evidence.raw_metadata.update(metadata)
        if metadata.get("last_job_status") and evidence.last_job_status == "unknown":
            evidence.last_job_status = str(metadata["last_job_status"]).lower()
        if metadata.get("last_job_error") and not evidence.last_job_error:
            evidence.last_job_error = str(metadata["last_job_error"])
        if metadata.get("source_device") and not evidence.source_device:
            evidence.source_device = str(metadata["source_device"])
        if metadata.get("target_device") and not evidence.target_device:
            evidence.target_device = str(metadata["target_device"])
        if metadata.get("source_mount") and not evidence.source_mount:
            evidence.source_mount = str(metadata["source_mount"])
        if metadata.get("target_mount") and not evidence.target_mount:
            evidence.target_mount = str(metadata["target_mount"])
        if "offsite_present" in metadata and evidence.target.offsite_copy is None:
            evidence.offsite_present = bool(metadata["offsite_present"])
