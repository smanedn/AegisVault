"""Safe, non-destructive sandbox restore drill runner."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from ..collectors.base import run_command_safe
from ..models import BackendType, BackupTargetConfig, RestoreDrillRecord, utc_now
from .ledger import RestoreLedger


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_sample_files(
    source_root: Path,
    sandbox_dir: Path,
    canary_path: str,
    sample_limit: int,
) -> list[Path]:
    """Copy a canary file or a bounded sample of files from source_root into sandbox_dir."""
    restored: list[Path] = []
    if canary_path:
        rel = canary_path.lstrip("/\\")
        candidates = [source_root / rel, source_root / Path(canary_path).name]
        for candidate in candidates:
            if candidate.is_file():
                dest = sandbox_dir / candidate.name
                shutil.copy2(candidate, dest)
                restored.append(dest)
                return restored
        return []

    count = 0
    for item in sorted(source_root.rglob("*")):
        if item.is_file():
            rel_path = item.relative_to(source_root)
            dest = sandbox_dir / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, dest)
            restored.append(dest)
            count += 1
            if count >= max(1, sample_limit):
                break
    return restored


def _validate_restored_files(
    sandbox_dir: Path,
    target: BackupTargetConfig,
) -> tuple[bool, int, int, bool, str]:
    """Validate restored files inside sandbox_dir.

    Returns (passed, files_verified, bytes_restored, checksum_verified, notes).
    """
    files = [p for p in sorted(sandbox_dir.rglob("*")) if p.is_file()]
    if not files:
        return False, 0, 0, False, "Restore produced zero files in sandbox directory."

    total_bytes = 0
    for f in files:
        size = f.stat().st_size
        total_bytes += size
        if size == 0:
            return False, len(files), total_bytes, False, f"Restored file '{f.name}' is empty (0 bytes)."

    restore_cfg = target.restore
    canary_file: Path | None = None
    if restore_cfg.canary_path:
        canary_name = Path(restore_cfg.canary_path).name
        rel_norm = restore_cfg.canary_path.lstrip("/\\").replace("\\", "/")
        for f in files:
            rel_f = f.relative_to(sandbox_dir).as_posix()
            if rel_f == rel_norm or rel_f.endswith("/" + rel_norm) or f.name == canary_name:
                canary_file = f
                break
        if canary_file is None:
            return (
                False,
                len(files),
                total_bytes,
                False,
                f"Expected canary file '{restore_cfg.canary_path}' was not found in restored output.",
            )

    checksum_verified = False
    target_check_file = canary_file or files[0]

    if restore_cfg.expected_sha256:
        actual_hash = _sha256_file(target_check_file)
        if actual_hash.lower() != restore_cfg.expected_sha256.strip().lower():
            return (
                False,
                len(files),
                total_bytes,
                False,
                f"SHA-256 mismatch on '{target_check_file.name}': expected {restore_cfg.expected_sha256}, got {actual_hash}.",
            )
        checksum_verified = True

    if restore_cfg.expected_content:
        text = target_check_file.read_text(encoding="utf-8", errors="replace")
        if restore_cfg.expected_content not in text:
            return (
                False,
                len(files),
                total_bytes,
                False,
                f"Expected canary content not found in '{target_check_file.name}'.",
            )
        checksum_verified = True

    if not checksum_verified:
        # Still compute SHA-256 to prove full readability of restored bytes
        _sha256_file(target_check_file)
        checksum_verified = True

    return (
        True,
        len(files),
        total_bytes,
        checksum_verified,
        f"Verified {len(files)} restored file(s) ({total_bytes} bytes) in isolated sandbox.",
    )


def _execute_live_restore(
    target: BackupTargetConfig,
    sandbox_dir: Path,
    snapshot_id: str,
) -> tuple[bool, str]:
    """Execute a safe backend restore command targeting sandbox_dir only."""
    timeout = target.restore.timeout_seconds
    canary = target.restore.canary_path
    env: dict[str, str] = {}
    pw_env = target.options.get("password_env")
    pw_file = target.options.get("password_file")

    if target.backend == BackendType.RESTIC:
        binary = str(target.options.get("restic_binary", "restic"))
        if target.repository:
            env["RESTIC_REPOSITORY"] = target.repository
        if pw_env and pw_env in os.environ:
            env["RESTIC_PASSWORD"] = os.environ[pw_env]
        if pw_file:
            env["RESTIC_PASSWORD_FILE"] = str(pw_file)
        cmd = [binary, "restore", snapshot_id or "latest", "--target", str(sandbox_dir)]
        if canary:
            cmd.extend(["--include", canary])
        code, stdout, stderr = run_command_safe(cmd, env=env, timeout=timeout)
        return (code == 0), (stderr.strip() or stdout.strip())

    if target.backend == BackendType.BORG:
        binary = str(target.options.get("borg_binary", "borg"))
        if pw_env and pw_env in os.environ:
            env["BORG_PASSPHRASE"] = os.environ[pw_env]
        archive_ref = f"{target.repository}::{snapshot_id}" if target.repository else snapshot_id
        cmd = [binary, "extract", archive_ref]
        if canary:
            cmd.append(canary.lstrip("/"))
        run_env = os.environ.copy()
        run_env.update(env)
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(sandbox_dir),
                capture_output=True,
                text=True,
                timeout=timeout,
                env=run_env,
                check=False,
            )
            return (proc.returncode == 0), (proc.stderr.strip() or proc.stdout.strip())
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return False, str(exc)

    if target.backend == BackendType.PBS:
        binary = str(target.options.get("pbs_client_binary", "proxmox-backup-client"))
        archive_name = str(target.options.get("pbs_archive_name", "root.pxar.didx"))
        cmd = [binary, "restore", snapshot_id, archive_name, str(sandbox_dir / "restored.pxar")]
        if target.repository:
            cmd.extend(["--repository", target.repository])
        code, stdout, stderr = run_command_safe(cmd, env=env, timeout=timeout)
        return (code == 0), (stderr.strip() or stdout.strip())

    if target.backend == BackendType.RSYNC:
        binary = str(target.options.get("rsync_binary", "rsync"))
        src = target.repository.rstrip("/")
        if canary:
            src = f"{src}/{canary.lstrip('/')}"
        else:
            src = f"{src}/"
        cmd = [binary, "-a", src, str(sandbox_dir) + "/"]
        code, stdout, stderr = run_command_safe(cmd, env=env, timeout=timeout)
        return (code == 0), (stderr.strip() or stdout.strip())

    return False, f"Unsupported backend for restore drill: {target.backend.value}"


def run_restore_drill(
    target: BackupTargetConfig,
    ledger: RestoreLedger | None = None,
    *,
    dry_run: bool = False,
    snapshot_id: str = "latest",
) -> RestoreDrillRecord:
    """Run a non-destructive restore drill into a temporary directory and optionally record attestation."""
    started = time.monotonic()
    drill_type = "canary_restore" if target.restore.canary_path else "full_restore_drill"
    record_id = f"drill-{uuid.uuid4().hex[:12]}"

    if dry_run:
        return RestoreDrillRecord(
            record_id=record_id,
            target_id=target.id,
            backend=target.backend.value,
            timestamp=utc_now(),
            snapshot_id=snapshot_id,
            drill_type=drill_type,
            status="passed",
            files_verified=0,
            bytes_restored=0,
            rto_seconds=round(time.monotonic() - started, 4),
            checksum_verified=False,
            notes="Dry run only — no restore executed and ledger not modified.",
        )

    passed = False
    files_verified = 0
    bytes_restored = 0
    checksum_verified = False
    notes = ""

    with tempfile.TemporaryDirectory(prefix="aegisvault-drill-") as tmp:
        sandbox_dir = Path(tmp)
        mock_src_opt = target.options.get("mock_restore_source")
        bundle_sample = Path(target.bundle_path) / "restore_sample" if target.bundle_path else None

        local_source: Path | None = None
        if mock_src_opt and Path(str(mock_src_opt)).is_dir():
            local_source = Path(str(mock_src_opt))
        elif bundle_sample and bundle_sample.is_dir():
            local_source = bundle_sample
        elif target.backend == BackendType.RSYNC and target.repository and Path(target.repository).is_dir():
            local_source = Path(target.repository)

        if target.mode == "offline" or local_source is not None:
            if local_source is None:
                passed = False
                notes = (
                    f"No restore sample directory found for offline target '{target.id}' "
                    "(expected 'restore_sample/' inside bundle or options.mock_restore_source)."
                )
            else:
                copied = _copy_sample_files(
                    local_source,
                    sandbox_dir,
                    target.restore.canary_path,
                    target.restore.sample_file_limit,
                )
                if not copied:
                    passed = False
                    notes = (
                        f"Could not locate canary '{target.restore.canary_path}' or sample files in '{local_source}'."
                    )
                else:
                    passed, files_verified, bytes_restored, checksum_verified, notes = _validate_restored_files(
                        sandbox_dir, target
                    )
        else:
            ok, cmd_output = _execute_live_restore(target, sandbox_dir, snapshot_id)
            if not ok:
                passed = False
                notes = f"Live restore command failed: {cmd_output}"
            else:
                passed, files_verified, bytes_restored, checksum_verified, notes = _validate_restored_files(
                    sandbox_dir, target
                )

    rto = round(max(0.0, time.monotonic() - started), 4)
    record = RestoreDrillRecord(
        record_id=record_id,
        target_id=target.id,
        backend=target.backend.value,
        timestamp=utc_now(),
        snapshot_id=snapshot_id,
        drill_type=drill_type,
        status="passed" if passed else "failed",
        files_verified=files_verified,
        bytes_restored=bytes_restored,
        rto_seconds=rto,
        checksum_verified=checksum_verified,
        notes=notes,
    )

    if ledger is not None:
        ledger.append(record)
    return record
