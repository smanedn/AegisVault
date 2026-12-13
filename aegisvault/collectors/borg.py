"""BorgBackup collector (live CLI + offline bundle & repo config INI)."""

from __future__ import annotations

import configparser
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


def _classify_borg_encryption(mode: str) -> tuple[EncryptionStatus, str]:
    normalized = (mode or "").strip().lower()
    if not normalized:
        return EncryptionStatus.UNKNOWN, "Borg encryption mode could not be determined."
    if normalized == "none":
        return EncryptionStatus.UNENCRYPTED, "Borg repository encryption is disabled (mode=none)."
    if normalized.startswith("authenticated"):
        return (
            EncryptionStatus.AUTHENTICATED_ONLY,
            f"Borg repository uses '{normalized}' (integrity/authentication only, data is NOT encrypted).",
        )
    if normalized.startswith(("repokey", "keyfile")):
        return (
            EncryptionStatus.ENCRYPTED,
            f"Borg repository is encrypted using mode '{normalized}'.",
        )
    return EncryptionStatus.UNKNOWN, f"Unrecognized Borg encryption mode '{normalized}'."


class BorgCollector(BaseCollector):
    """Collects archive, encryption, retention, and job evidence for BorgBackup repositories."""

    def collect(self, target: BackupTargetConfig) -> BackupEvidence:
        evidence = BackupEvidence(target=target)
        proto, inferred_host, transport_enc, repo_path = parse_repository_location(target.repository)
        evidence.transport_protocol = proto
        evidence.transport_encrypted = transport_enc
        if not evidence.target_host and inferred_host:
            evidence.target_host = inferred_host

        bundle_dir = Path(target.bundle_path) if target.bundle_path else None
        info_data: dict[str, Any] = {}
        list_data: dict[str, Any] = {}
        metadata: dict[str, Any] = {}
        repo_cfg_mode = ""

        if target.mode == "offline":
            if not bundle_dir or not bundle_dir.is_dir():
                evidence.collection_errors.append(
                    f"Offline bundle directory not found: '{target.bundle_path}'"
                )
            else:
                meta = load_json_if_exists(bundle_dir / "metadata.json")
                if isinstance(meta, dict):
                    metadata = meta
                info_json = load_json_if_exists(bundle_dir / "info.json")
                if isinstance(info_json, dict):
                    info_data = info_json
                list_json = load_json_if_exists(bundle_dir / "list.json")
                if isinstance(list_json, dict):
                    list_data = list_json
                # Direct Borg repository INI config file (if present in bundle)
                for cfg_name in ("config", "repo_config", "borg_config"):
                    cfg_path = bundle_dir / cfg_name
                    if cfg_path.is_file():
                        repo_cfg_mode = self._parse_repo_config(cfg_path)
                        break
                if not info_data and not list_data and not repo_cfg_mode:
                    evidence.collection_errors.append(
                        f"No Borg info.json, list.json, or repo config found in '{bundle_dir}'."
                    )
        else:
            info_data, list_data = self._collect_live(target, evidence)
            if proto == "local" and repo_path:
                local_cfg = Path(repo_path) / "config"
                if local_cfg.is_file():
                    repo_cfg_mode = self._parse_repo_config(local_cfg)

        self._extract_encryption(info_data, list_data, repo_cfg_mode, metadata, evidence)
        self._extract_archives(list_data, info_data, evidence)
        self._apply_metadata(metadata, evidence)
        self._inspect_jobs_and_logs(target, bundle_dir, evidence)
        evaluate_colocation(evidence, repo_protocol=proto, repo_path=repo_path)
        return evidence

    def _build_env(self, target: BackupTargetConfig) -> dict[str, str]:
        env: dict[str, str] = {}
        if target.repository:
            env["BORG_REPO"] = target.repository
        pw_env = target.options.get("password_env")
        if pw_env and pw_env in os.environ:
            env["BORG_PASSPHRASE"] = os.environ[pw_env]
        env.setdefault("BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK", "yes")
        env.setdefault("BORG_RELOCATED_REPO_ACCESS_IS_OK", "yes")
        return env

    def _collect_live(
        self, target: BackupTargetConfig, evidence: BackupEvidence
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        binary = str(target.options.get("borg_binary", "borg"))
        ssh_host = target.options.get("ssh_host")
        timeout = int(target.options.get("timeout_seconds", 60))
        env = self._build_env(target)

        info_data: dict[str, Any] = {}
        list_data: dict[str, Any] = {}

        info_cmd = [binary, "info", "--json"]
        if target.repository:
            info_cmd.append(target.repository)
        code, stdout, stderr = run_command_safe(
            info_cmd, env=env, timeout=timeout, ssh_host=str(ssh_host) if ssh_host else None
        )
        if code == 0 and stdout.strip():
            try:
                parsed = json.loads(stdout)
                if isinstance(parsed, dict):
                    info_data = parsed
            except json.JSONDecodeError as exc:
                evidence.collection_errors.append(f"Failed to parse borg info JSON: {exc}")
        elif code != 0:
            evidence.collection_errors.append(
                f"borg info failed (exit {code}): {stderr.strip() or stdout.strip()}"
            )

        list_cmd = [binary, "list", "--json"]
        if target.repository:
            list_cmd.append(target.repository)
        code_l, stdout_l, stderr_l = run_command_safe(
            list_cmd, env=env, timeout=timeout, ssh_host=str(ssh_host) if ssh_host else None
        )
        if code_l == 0 and stdout_l.strip():
            try:
                parsed_l = json.loads(stdout_l)
                if isinstance(parsed_l, dict):
                    list_data = parsed_l
            except json.JSONDecodeError as exc:
                evidence.collection_errors.append(f"Failed to parse borg list JSON: {exc}")
        elif code_l != 0:
            evidence.collection_errors.append(
                f"borg list failed (exit {code_l}): {stderr_l.strip() or stdout_l.strip()}"
            )

        return info_data, list_data

    def _parse_repo_config(self, cfg_path: Path) -> str:
        parser = configparser.ConfigParser()
        try:
            parser.read(cfg_path, encoding="utf-8")
        except (configparser.Error, OSError):
            return ""
        if parser.has_option("repository", "key"):
            return "repokey"
        if parser.has_option("encryption", "mode"):
            return parser.get("encryption", "mode").strip()
        return ""

    def _extract_encryption(
        self,
        info_data: dict[str, Any],
        list_data: dict[str, Any],
        repo_cfg_mode: str,
        metadata: dict[str, Any],
        evidence: BackupEvidence,
    ) -> None:
        enc_mode = ""
        for container in (info_data, list_data):
            enc = container.get("encryption")
            if isinstance(enc, dict) and enc.get("mode"):
                enc_mode = str(enc["mode"])
                break
        if not enc_mode and repo_cfg_mode:
            enc_mode = repo_cfg_mode
        if not enc_mode and metadata.get("encryption_mode"):
            enc_mode = str(metadata["encryption_mode"])

        status, details = _classify_borg_encryption(enc_mode)
        evidence.encryption_status = status
        evidence.encryption_mode = enc_mode
        evidence.encryption_details = details

        # Warn if keyfile mode is used without confirmed off-host key export
        if enc_mode.lower().startswith("keyfile") and not metadata.get("keyfile_backed_up"):
            if not evidence.target.options.get("keyfile_backed_up"):
                evidence.credential_issues.append(
                    f"Borg uses '{enc_mode}' encryption without confirmed off-host backup of the Borg keyfile."
                )

    def _extract_archives(
        self,
        list_data: dict[str, Any],
        info_data: dict[str, Any],
        evidence: BackupEvidence,
    ) -> None:
        raw_archives = list_data.get("archives")
        if not isinstance(raw_archives, list):
            raw_archives = info_data.get("archives", [])

        summaries: list[SnapshotSummary] = []
        enc_bool = evidence.encryption_status == EncryptionStatus.ENCRYPTED
        for item in raw_archives or []:
            if not isinstance(item, dict):
                continue
            ts = parse_timestamp(item.get("time") or item.get("start") or item.get("end"))
            if ts is None:
                continue
            snap_id = str(item.get("name") or item.get("archive") or item.get("id") or "")
            host = str(item.get("hostname", ""))
            summaries.append(
                SnapshotSummary(
                    snapshot_id=snap_id,
                    timestamp=ts,
                    hostname=host,
                    encrypted=enc_bool if evidence.encryption_status != EncryptionStatus.UNKNOWN else None,
                    crypt_mode=evidence.encryption_mode,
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

        # Repository location from borg JSON if target.repository was empty
        repo_meta = info_data.get("repository") or list_data.get("repository") or {}
        if isinstance(repo_meta, dict) and repo_meta.get("location") and not evidence.target.repository:
            _, inferred_host, transport_enc, _ = parse_repository_location(str(repo_meta["location"]))
            if not evidence.target_host and inferred_host:
                evidence.target_host = inferred_host
            if evidence.transport_encrypted is None:
                evidence.transport_encrypted = transport_enc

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
            has_prune = bool(
                re.search(r"\bborg\b[^\n]*\bprune\b", combined)
                or re.search(r"^\s*retention\s*:", combined, re.MULTILINE)
            )
            has_compact = bool(re.search(r"\bborg\b[^\n]*\bcompact\b", combined))
            parsed_ret = parse_retention_flags(combined, mechanism="borg prune")
            if parsed_ret.configured:
                parsed_ret.details["compact_detected"] = has_compact
                evidence.retention = parsed_ret
            elif has_prune:
                evidence.retention = RetentionPolicy(
                    configured=True,
                    mechanism="borg prune",
                    details={"compact_detected": has_compact},
                )
            if re.search(r"\bborg\b[^\n]*\bcheck\b", combined):
                evidence.raw_metadata["check_scheduled"] = True

        pw_file = str(target.options.get("password_file", ""))
        evidence.credential_issues.extend(scan_credential_issues(texts, password_file=pw_file))

        log_files = [str(p) for p in target.options.get("log_files", [])]
        logs = read_text_files(log_files, bundle_dir, subdir_names=("logs",), extensions=(".log",))
        for _, log_text in logs:
            if evidence.last_job_status == "unknown":
                if re.search(r"(?:terminating with error status|RemoteException|Failed to create)", log_text, re.IGNORECASE):
                    evidence.last_job_status = "failed"
                elif re.search(r"(?:Archive name:|terminating with success status)", log_text, re.IGNORECASE):
                    evidence.last_job_status = "ok"
            if evidence.last_integrity_check_at is None:
                m_check = re.search(
                    r"(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}Z?)\s+.*(?:check finished|Finished repository check)",
                    log_text,
                    re.IGNORECASE,
                )
                if m_check:
                    evidence.last_integrity_check_at = parse_timestamp(m_check.group(1))
                    evidence.last_integrity_check_status = "ok"
