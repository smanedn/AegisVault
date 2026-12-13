"""Proxmox Backup Server (PBS) collector using stdlib urllib/ssl + offline .cfg/JSON parser."""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from ..models import (
    BackupEvidence,
    BackupTargetConfig,
    EncryptionStatus,
    RestoreDrillRecord,
    RetentionPolicy,
    SnapshotSummary,
    parse_timestamp,
)
from .base import (
    BaseCollector,
    evaluate_colocation,
    load_json_if_exists,
    parse_repository_location,
)


def parse_proxmox_cfg(text: str) -> list[dict[str, Any]]:
    """Parse Proxmox section-based .cfg files (datastore.cfg, prune.cfg, verification.cfg, sync.cfg).

    Format example:
        prune: prune-prod
            datastore prod-datastore
            keep-daily 7
            keep-weekly 4
            schedule daily
    """
    sections: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace() and ":" in raw_line:
            sec_type, sec_id = raw_line.split(":", 1)
            current = {"_type": sec_type.strip(), "id": sec_id.strip()}
            sections.append(current)
        elif current is not None:
            parts = raw_line.strip().split(None, 1)
            key = parts[0]
            val = parts[1].strip() if len(parts) > 1 else True
            current[key] = val
    return sections


class PBSCollector(BaseCollector):
    """Collects datastore, snapshot encryption, verification, prune, sync, and task evidence from PBS."""

    def collect(self, target: BackupTargetConfig) -> BackupEvidence:
        evidence = BackupEvidence(target=target)
        datastore = str(target.options.get("pbs_datastore", "")).strip()
        if not datastore and "/" in target.repository:
            datastore = target.repository.rstrip("/").rsplit("/", 1)[-1]

        pbs_url = str(target.options.get("pbs_url", "")).strip()
        if pbs_url:
            proto, inferred_host, transport_enc, _ = parse_repository_location(pbs_url)
        else:
            proto, inferred_host, transport_enc, _ = parse_repository_location(target.repository)
            if proto == "remote":
                proto = "https"
                transport_enc = True

        evidence.transport_protocol = proto
        evidence.transport_encrypted = transport_enc
        if not evidence.target_host and inferred_host:
            evidence.target_host = inferred_host

        snapshots_raw: list[dict[str, Any]] = []
        prune_jobs: list[dict[str, Any]] = []
        verify_jobs: list[dict[str, Any]] = []
        sync_jobs: list[dict[str, Any]] = []
        tasks_raw: list[dict[str, Any]] = []
        datastores_cfg: list[dict[str, Any]] = []
        metadata: dict[str, Any] = {}

        if target.mode == "offline":
            bundle_dir = Path(target.bundle_path) if target.bundle_path else None
            if not bundle_dir or not bundle_dir.is_dir():
                evidence.collection_errors.append(
                    f"Offline bundle directory not found: '{target.bundle_path}'"
                )
            else:
                meta = load_json_if_exists(bundle_dir / "metadata.json")
                if isinstance(meta, dict):
                    metadata = meta
                snapshots_raw = self._unwrap_data(load_json_if_exists(bundle_dir / "snapshots.json"))
                tasks_raw = self._unwrap_data(load_json_if_exists(bundle_dir / "tasks.json"))
                prune_jobs = self._load_pbs_section(bundle_dir, "prune.json", "prune.cfg")
                verify_jobs = self._load_pbs_section(bundle_dir, "verify.json", "verification.cfg")
                sync_jobs = self._load_pbs_section(bundle_dir, "sync.json", "sync.cfg")
                datastores_cfg = self._load_pbs_section(bundle_dir, "datastore.json", "datastore.cfg")
        else:
            if not pbs_url:
                evidence.collection_errors.append("Missing required option 'pbs_url' for live PBS target.")
            elif not datastore:
                evidence.collection_errors.append("Missing required option 'pbs_datastore' for live PBS target.")
            else:
                snapshots_raw = self._api_get(target, f"/api2/json/admin/datastore/{urllib.parse.quote(datastore)}/snapshots", evidence)
                prune_jobs = self._api_get(target, "/api2/json/config/prune", evidence)
                verify_jobs = self._api_get(target, "/api2/json/config/verify", evidence)
                sync_jobs = self._api_get(target, "/api2/json/config/sync", evidence)
                tasks_raw = self._api_get(target, "/api2/json/nodes/localhost/tasks?limit=100", evidence)

        # Match datastore entry if available
        ds_entry = next((d for d in datastores_cfg if str(d.get("id") or d.get("name") or "") == datastore), None)
        if ds_entry and ds_entry.get("path") and not evidence.target_mount:
            evidence.target_mount = str(ds_entry["path"])

        self._process_snapshots(snapshots_raw, evidence)
        self._process_prune_jobs(prune_jobs, datastore, evidence)
        self._process_sync_jobs(sync_jobs, datastore, evidence)
        self._process_verify_and_tasks(verify_jobs, tasks_raw, datastore, evidence)
        self._apply_metadata(metadata, evidence)
        evaluate_colocation(evidence, repo_protocol=proto, repo_path=evidence.target_mount)
        return evidence

    def _unwrap_data(self, payload: Any) -> list[dict[str, Any]]:
        if isinstance(payload, dict) and isinstance(payload.get("data"), list):
            return [x for x in payload["data"] if isinstance(x, dict)]
        if isinstance(payload, list):
            return [x for x in payload if isinstance(x, dict)]
        return []

    def _load_pbs_section(self, bundle_dir: Path, json_name: str, cfg_name: str) -> list[dict[str, Any]]:
        json_data = load_json_if_exists(bundle_dir / json_name)
        if json_data is not None:
            return self._unwrap_data(json_data)
        cfg_path = bundle_dir / cfg_name
        if cfg_path.is_file():
            return parse_proxmox_cfg(cfg_path.read_text(encoding="utf-8", errors="replace"))
        return []

    def _api_get(
        self,
        target: BackupTargetConfig,
        endpoint: str,
        evidence: BackupEvidence,
    ) -> list[dict[str, Any]]:
        base_url = str(target.options.get("pbs_url", "")).rstrip("/")
        url = f"{base_url}{endpoint}"
        token_id = str(target.options.get("pbs_token_id", "")).strip()
        secret = str(target.options.get("pbs_token_secret", "")).strip()
        secret_env = str(target.options.get("pbs_token_secret_env", "")).strip()
        if not secret and secret_env:
            secret = os.environ.get(secret_env, "").strip()

        headers = {"Accept": "application/json"}
        if token_id and secret:
            headers["Authorization"] = f"PBSAPIToken={token_id}:{secret}"

        ctx: ssl.SSLContext | None = None
        if url.lower().startswith("https://"):
            ca_file = target.options.get("pbs_ca_file")
            insecure = bool(target.options.get("pbs_insecure", False))
            if insecure:
                ctx = ssl._create_unverified_context()
            elif ca_file:
                ctx = ssl.create_default_context(cafile=str(ca_file))
            else:
                ctx = ssl.create_default_context()

        req = urllib.request.Request(url, headers=headers, method="GET")
        timeout = int(target.options.get("timeout_seconds", 20))
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return self._unwrap_data(json.loads(raw))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ssl.SSLError, OSError) as exc:
            evidence.collection_errors.append(f"PBS API request failed for {endpoint}: {exc}")
            return []

    def _process_snapshots(
        self, snapshots_raw: list[dict[str, Any]], evidence: BackupEvidence
    ) -> None:
        summaries: list[SnapshotSummary] = []
        crypt_modes: set[str] = set()
        unencrypted_count = 0
        encrypted_count = 0
        latest_verify_time = None
        latest_verify_state = "unknown"

        for item in snapshots_raw:
            ts = parse_timestamp(item.get("backup-time"))
            if ts is None:
                continue
            b_type = str(item.get("backup-type", "vm"))
            b_id = str(item.get("backup-id", "unknown"))
            snap_id = f"{b_type}/{b_id}/{int(ts.timestamp())}"

            # PBS reports crypt-mode at snapshot or inside files[] entries
            crypt_mode = str(item.get("crypt-mode", "")).strip().lower()
            if not crypt_mode and isinstance(item.get("files"), list):
                file_modes = {
                    str(f.get("crypt-mode", "")).strip().lower()
                    for f in item["files"]
                    if isinstance(f, dict) and f.get("crypt-mode")
                }
                if "none" in file_modes:
                    crypt_mode = "none"
                elif "sign-only" in file_modes:
                    crypt_mode = "sign-only"
                elif "encrypt" in file_modes:
                    crypt_mode = "encrypt"

            if crypt_mode:
                crypt_modes.add(crypt_mode)
            if crypt_mode == "encrypt":
                encrypted_count += 1
                is_enc: bool | None = True
            elif crypt_mode in ("none", "sign-only"):
                unencrypted_count += 1
                is_enc = False
            else:
                is_enc = None

            ver_obj = item.get("verification")
            ver_state = ""
            ver_time = None
            verified_bool: bool | None = None
            if isinstance(ver_obj, dict):
                ver_state = str(ver_obj.get("state", "")).lower()
                ver_time = parse_timestamp(ver_obj.get("upid_time") or ver_obj.get("time"))
                if ver_state == "ok":
                    verified_bool = True
                elif ver_state:
                    verified_bool = False
                if ver_time and (latest_verify_time is None or ver_time > latest_verify_time):
                    latest_verify_time = ver_time
                    latest_verify_state = ver_state or "unknown"
                elif ver_state and latest_verify_state == "unknown":
                    latest_verify_state = ver_state

            summaries.append(
                SnapshotSummary(
                    snapshot_id=snap_id,
                    timestamp=ts,
                    hostname=b_id,
                    encrypted=is_enc,
                    crypt_mode=crypt_mode,
                    verified=verified_bool,
                    verification_state=ver_state,
                    verification_time=ver_time,
                )
            )

        summaries.sort(key=lambda s: s.timestamp)
        evidence.snapshots = summaries
        if summaries:
            latest = summaries[-1]
            evidence.latest_snapshot_at = latest.timestamp
            evidence.latest_snapshot_id = latest.snapshot_id

        if unencrypted_count > 0:
            if "sign-only" in crypt_modes and "none" not in crypt_modes and encrypted_count == 0:
                evidence.encryption_status = EncryptionStatus.AUTHENTICATED_ONLY
            else:
                evidence.encryption_status = EncryptionStatus.UNENCRYPTED
            evidence.encryption_mode = ",".join(sorted(crypt_modes)) or "none"
            evidence.encryption_details = (
                f"{unencrypted_count} of {len(summaries)} PBS snapshots are not client-side encrypted "
                f"(modes: {evidence.encryption_mode})."
            )
        elif encrypted_count > 0:
            evidence.encryption_status = EncryptionStatus.ENCRYPTED
            evidence.encryption_mode = "encrypt"
            evidence.encryption_details = f"All {encrypted_count} PBS snapshots use client-side encryption."

        if latest_verify_time is not None:
            evidence.last_integrity_check_at = latest_verify_time
            evidence.last_integrity_check_status = latest_verify_state

    def _process_prune_jobs(
        self, prune_jobs: list[dict[str, Any]], datastore: str, evidence: BackupEvidence
    ) -> None:
        matching = [
            j
            for j in prune_jobs
            if (not datastore or str(j.get("store") or j.get("datastore") or "") == datastore)
            and not bool(j.get("disable", False))
        ]
        if not matching:
            return

        policy = RetentionPolicy(configured=True, mechanism="pbs prune job")
        for job in matching:
            for field_name, key in (
                ("keep_last", "keep-last"),
                ("keep_hourly", "keep-hourly"),
                ("keep_daily", "keep-daily"),
                ("keep_weekly", "keep-weekly"),
                ("keep_monthly", "keep-monthly"),
                ("keep_yearly", "keep-yearly"),
            ):
                if key in job and str(job[key]).isdigit():
                    val = int(job[key])
                    current = getattr(policy, field_name)
                    if current is None or val > current:
                        setattr(policy, field_name, val)
        policy.details["job_ids"] = [str(j.get("id", "")) for j in matching]
        evidence.retention = policy

    def _process_sync_jobs(
        self, sync_jobs: list[dict[str, Any]], datastore: str, evidence: BackupEvidence
    ) -> None:
        if evidence.target.offsite_copy is not None:
            return
        matching = [
            j
            for j in sync_jobs
            if not bool(j.get("disable", False))
            and (
                not datastore
                or str(j.get("store") or j.get("datastore") or j.get("remote-store") or "") == datastore
            )
        ]
        if matching:
            evidence.offsite_present = True
            evidence.raw_metadata["sync_jobs"] = [str(j.get("id", "")) for j in matching]
        else:
            evidence.offsite_present = False

    def _process_verify_and_tasks(
        self,
        verify_jobs: list[dict[str, Any]],
        tasks_raw: list[dict[str, Any]],
        datastore: str,
        evidence: BackupEvidence,
    ) -> None:
        if verify_jobs:
            matching_v = [
                v
                for v in verify_jobs
                if not bool(v.get("disable", False))
                and (not datastore or str(v.get("store") or v.get("datastore") or "") == datastore)
            ]
            evidence.raw_metadata["verify_jobs_configured"] = len(matching_v) > 0

        for task in tasks_raw:
            wtype = str(task.get("worker_type", "")).lower()
            wid = str(task.get("worker_id", ""))
            status = str(task.get("status", "")).strip()
            end_ts = parse_timestamp(task.get("endtime") or task.get("starttime"))
            start_ts = parse_timestamp(task.get("starttime"))

            if datastore and wid and datastore not in wid and wtype not in ("backup", "reader"):
                continue

            is_ok = status.upper() == "OK"
            if wtype == "backup" and end_ts is not None:
                if evidence.last_job_status == "unknown":
                    evidence.last_job_status = "ok" if is_ok else "failed"
                    if not is_ok:
                        evidence.last_job_error = status

            elif wtype in ("verificationjob", "verify", "verify_group", "verify_snapshot") and end_ts is not None:
                if evidence.last_integrity_check_at is None or end_ts > evidence.last_integrity_check_at:
                    evidence.last_integrity_check_at = end_ts
                    evidence.last_integrity_check_status = "ok" if is_ok else "failed"

            elif wtype in ("reader", "restore", "file-restore") and end_ts is not None:
                duration = (end_ts - start_ts).total_seconds() if start_ts and end_ts >= start_ts else 0.0
                evidence.restore_records.append(
                    RestoreDrillRecord(
                        record_id=str(task.get("upid") or f"pbs-task-{int(end_ts.timestamp())}"),
                        target_id=evidence.target.id,
                        backend="pbs",
                        timestamp=end_ts,
                        snapshot_id=wid or evidence.latest_snapshot_id,
                        drill_type="canary_restore",
                        status="passed" if is_ok else "failed",
                        files_verified=1 if is_ok else 0,
                        rto_seconds=max(0.0, duration),
                        checksum_verified=is_ok,
                        notes=f"Observed from PBS task ({wtype}): {status}",
                    )
                )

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
        if "offsite_present" in metadata and evidence.target.offsite_copy is None:
            evidence.offsite_present = bool(metadata["offsite_present"])
        if metadata.get("pbs_insecure") or evidence.target.options.get("pbs_insecure"):
            evidence.credential_issues.append(
                "PBS API TLS certificate verification is disabled (pbs_insecure=true)."
            )
        # Check for hardcoded PBS token secret directly in config instead of env var
        if evidence.target.options.get("pbs_token_secret") and not evidence.target.options.get("pbs_token_secret_env"):
            evidence.credential_issues.append(
                "PBS API token secret is stored inline in configuration; use 'pbs_token_secret_env' instead."
            )
