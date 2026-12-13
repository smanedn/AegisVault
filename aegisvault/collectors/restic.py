"""Restic backup collector (live CLI + offline bundle)."""

from __future__ import annotations

import json
import os
import re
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
    run_command_safe,
    scan_credential_issues,
)


class ResticCollector(BaseCollector):
    """Collects snapshot, encryption, retention, and job evidence for restic repositories."""

    def collect(self, target: BackupTargetConfig) -> BackupEvidence:
        evidence = BackupEvidence(target=target)
        # Restic encrypts all repositories by design (AES-256-CTR + Poly1305-AES).
        evidence.encryption_status = EncryptionStatus.ENCRYPTED
        evidence.encryption_mode = "restic-native-aes256-poly1305"
        evidence.encryption_details = "Restic enforces authenticated encryption on all repositories."

        proto, inferred_host, transport_enc, repo_path = parse_repository_location(target.repository)
        evidence.transport_protocol = proto
        evidence.transport_encrypted = transport_enc
        if not evidence.target_host and inferred_host:
            evidence.target_host = inferred_host

        bundle_dir = Path(target.bundle_path) if target.bundle_path else None
        snapshots_raw: list[dict[str, Any]] = []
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
                snaps = load_json_if_exists(bundle_dir / "snapshots.json")
                if isinstance(snaps, list):
                    snapshots_raw = snaps
                elif snaps is None:
                    evidence.collection_errors.append(
                        f"Missing snapshots.json in restic offline bundle '{bundle_dir}'."
                    )
        else:
            snapshots_raw = self._collect_live_snapshots(target, evidence)

        self._populate_snapshots(snapshots_raw, evidence)
        self._apply_metadata(metadata, evidence)
        self._inspect_jobs_and_logs(target, bundle_dir, evidence)
        evaluate_colocation(evidence, repo_protocol=proto, repo_path=repo_path)
        return evidence

    def _build_env(self, target: BackupTargetConfig) -> dict[str, str]:
        env: dict[str, str] = {}
        if target.repository:
            env["RESTIC_REPOSITORY"] = target.repository
        pw_env = target.options.get("password_env")
        if pw_env and pw_env in os.environ:
            env["RESTIC_PASSWORD"] = os.environ[pw_env]
        pw_file = target.options.get("password_file")
        if pw_file:
            env["RESTIC_PASSWORD_FILE"] = str(pw_file)
        return env

    def _collect_live_snapshots(
        self, target: BackupTargetConfig, evidence: BackupEvidence
    ) -> list[dict[str, Any]]:
        binary = str(target.options.get("restic_binary", "restic"))
        ssh_host = target.options.get("ssh_host")
        argv = [binary, "snapshots", "--json"]
        if target.repository:
            argv.extend(["-r", target.repository])
        code, stdout, stderr = run_command_safe(
            argv,
            env=self._build_env(target),
            timeout=int(target.options.get("timeout_seconds", 60)),
            ssh_host=str(ssh_host) if ssh_host else None,
        )
        if code != 0:
            evidence.collection_errors.append(
                f"restic snapshots failed (exit {code}): {stderr.strip() or stdout.strip()}"
            )
            return []
        try:
            parsed = json.loads(stdout or "[]")
            return parsed if isinstance(parsed, list) else []
        except json.JSONDecodeError as exc:
            evidence.collection_errors.append(f"Failed to parse restic snapshots JSON: {exc}")
            return []

    def _populate_snapshots(
        self, snapshots_raw: list[dict[str, Any]], evidence: BackupEvidence
    ) -> None:
        summaries: list[SnapshotSummary] = []
        for item in snapshots_raw:
            if not isinstance(item, dict):
                continue
            ts = parse_timestamp(item.get("time"))
            if ts is None:
                continue
            snap_id = str(item.get("short_id") or item.get("id") or "")
            host = str(item.get("hostname", ""))
            paths = [str(p) for p in item.get("paths", []) if p]
            summaries.append(
                SnapshotSummary(
                    snapshot_id=snap_id,
                    timestamp=ts,
                    hostname=host,
                    paths=paths,
                    encrypted=True,
                    crypt_mode="restic-native",
                )
            )

        summaries.sort(key=lambda s: s.timestamp)
        evidence.snapshots = summaries
        if summaries:
            latest = summaries[-1]
            evidence.latest_snapshot_at = latest.timestamp
            evidence.latest_snapshot_id = latest.snapshot_id
            if not evidence.source_host and latest.hostname:
                evidence.source_host = latest.hostname

    def _apply_metadata(self, metadata: dict[str, Any], evidence: BackupEvidence) -> None:
        if not metadata:
            return
        evidence.raw_metadata.update(metadata)
        if metadata.get("last_job_status"):
            evidence.last_job_status = str(metadata["last_job_status"]).lower()
        if metadata.get("last_job_error"):
            evidence.last_job_error = str(metadata["last_job_error"])
        if metadata.get("last_check_at"):
            evidence.last_integrity_check_at = parse_timestamp(metadata["last_check_at"])
        if metadata.get("last_check_status"):
            evidence.last_integrity_check_status = str(metadata["last_check_status"]).lower()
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

    def _inspect_jobs_and_logs(
        self,
        target: BackupTargetConfig,
        bundle_dir: Path | None,
        evidence: BackupEvidence,
    ) -> None:
        job_files = [str(p) for p in target.options.get("job_files", [])]
        texts = read_text_files(job_files, bundle_dir)

        combined = "\n".join(content for _, content in texts)
        if combined:
            has_forget = bool(
                re.search(r"\brestic\b[^\n]*\bforget\b", combined)
                or re.search(r"^\s*forget\s*:", combined, re.MULTILINE)
                or re.search(r"^\s*\[[^\]]*\.retention\]", combined, re.MULTILINE)
            )
            has_prune = bool(re.search(r"--prune\b|\brestic\b[^\n]*\bprune\b|prune\s*[:=]\s*true", combined, re.IGNORECASE))
            parsed_ret = parse_retention_flags(combined, mechanism="restic forget --prune" if has_prune else "restic forget")
            if parsed_ret.configured:
                parsed_ret.details["prune_enabled"] = has_prune
                parsed_ret.details["forget_command_detected"] = has_forget
                evidence.retention = parsed_ret
            elif has_forget:
                evidence.retention = RetentionPolicy(
                    configured=True,
                    mechanism="restic forget",
                    details={"prune_enabled": has_prune},
                )

            if re.search(r"\brestic\b[^\n]*\bcheck\b", combined):
                evidence.raw_metadata["check_scheduled"] = True

        pw_file = str(target.options.get("password_file", ""))
        evidence.credential_issues.extend(scan_credential_issues(texts, password_file=pw_file))

        # Inspect optional logs for job errors or check timestamps
        log_files = [str(p) for p in target.options.get("log_files", [])]
        logs = read_text_files(log_files, bundle_dir, subdir_names=("logs",), extensions=(".log",))
        for _, log_text in logs:
            if evidence.last_job_status == "unknown":
                if re.search(r"(?:fatal|error|failed)\s*:", log_text, re.IGNORECASE):
                    evidence.last_job_status = "failed"
                elif re.search(r"snapshot\s+[0-9a-f]+\s+saved", log_text, re.IGNORECASE):
                    evidence.last_job_status = "ok"
            if evidence.last_integrity_check_at is None:
                m_check = re.search(
                    r"(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}Z?)\s+.*no errors were found",
                    log_text,
                    re.IGNORECASE,
                )
                if m_check:
                    evidence.last_integrity_check_at = parse_timestamp(m_check.group(1))
                    evidence.last_integrity_check_status = "ok"
