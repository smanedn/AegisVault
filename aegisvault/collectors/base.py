"""Base collector interface and shared parsing/normalization helpers."""

from __future__ import annotations

import json
import os
import re
import shlex
import socket
import stat
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..models import BackupEvidence, BackupTargetConfig, RetentionPolicy

LOCAL_HOST_ALIASES = {"", "local", "localhost", "127.0.0.1", "::1"}

_WINDOWS_DRIVE_RE = re.compile(r"^([A-Za-z]):[\\/]")
_SCP_STYLE_RE = re.compile(r"^(?:(?P<user>[^@/\s]+)@)?(?P<host>[A-Za-z0-9._-]+):(?P<path>[^:].*)$")
_RSYNC_DAEMON_RE = re.compile(r"^(?:(?P<user>[^@/\s]+)@)?(?P<host>[A-Za-z0-9._-]+)::(?P<module>.+)$")
_NVME_PART_RE = re.compile(r"^(/dev/nvme\d+n\d+)p\d+$")
_MMC_PART_RE = re.compile(r"^(/dev/mmcblk\d+)p\d+$")
_SD_PART_RE = re.compile(r"^(/dev/(?:sd|vd|hd|xvd)[a-z]+)\d+$")

_CLOUD_PROTOCOLS = {"s3", "b2", "gs", "azure", "swift", "rclone"}


def normalize_host(host: str) -> str:
    """Normalize a hostname or IP string for comparison."""
    raw = (host or "").strip().lower()
    if not raw:
        return ""
    if raw.startswith("[") and "]" in raw:
        raw = raw[1 : raw.index("]")]
    elif ":" in raw and raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    if raw in LOCAL_HOST_ALIASES:
        return "localhost"
    return raw.rstrip(".")


def short_hostname(host: str) -> str:
    norm = normalize_host(host)
    if norm in ("", "localhost") or norm.replace(".", "").isdigit():
        return norm
    return norm.split(".", 1)[0]


def is_local_host_ref(host: str) -> bool:
    return normalize_host(host) in ("", "localhost")


def extract_disk_base(device: str) -> str:
    """Normalize a block device, ZFS dataset, UUID, or Windows drive to its underlying disk/pool."""
    raw = (device or "").strip()
    if not raw:
        return ""
    win_match = _WINDOWS_DRIVE_RE.match(raw)
    if win_match:
        return f"{win_match.group(1).lower()}:"
    if len(raw) == 2 and raw[1] == ":" and raw[0].isalpha():
        return raw.lower()
    lower = raw.lower()
    if lower.startswith(("uuid=", "partuuid=", "label=")):
        return lower
    for pattern in (_NVME_PART_RE, _MMC_PART_RE, _SD_PART_RE):
        m = pattern.match(raw)
        if m:
            return m.group(1)
    # ZFS pool/dataset notation (e.g., rpool/ROOT/pve-1 -> rpool)
    if not raw.startswith("/") and "/" in raw:
        return raw.split("/", 1)[0].lower()
    return lower


def extract_windows_drive(path: str) -> str:
    m = _WINDOWS_DRIVE_RE.match((path or "").strip())
    return f"{m.group(1).lower()}:" if m else ""


def parse_repository_location(repo: str) -> tuple[str, str, bool | None, str]:
    """Parse repository URI/path into (protocol, target_host, transport_encrypted, path_part)."""
    raw = (repo or "").strip()
    if not raw:
        return ("unknown", "", None, "")

    # Restic-style prefixes: s3:..., b2:..., sftp:..., rest:..., rclone:..., gs:..., azure:...
    for prefix in ("s3:", "b2:", "gs:", "azure:", "swift:", "rclone:", "sftp:", "rest:"):
        if raw.lower().startswith(prefix):
            proto = prefix[:-1]
            rest = raw[len(prefix) :]
            if proto == "rest":
                parsed = urlparse(rest)
                scheme = parsed.scheme.lower()
                host = parsed.hostname or ""
                if scheme == "https":
                    return ("rest-https", host, True, parsed.path)
                if scheme == "http":
                    return ("rest-http", host, False, parsed.path)
                return ("rest", host, None, rest)
            if proto == "s3":
                if rest.startswith(("http://", "https://")):
                    parsed = urlparse(rest)
                    return ("s3", parsed.hostname or "", parsed.scheme.lower() == "https", parsed.path)
                host = rest.split("/", 1)[0]
                return ("s3", host, True, rest)
            if proto == "sftp":
                if rest.startswith("sftp://"):
                    parsed = urlparse(rest)
                    return ("sftp", parsed.hostname or "", True, parsed.path)
                m = _SCP_STYLE_RE.match(rest)
                if m:
                    return ("sftp", m.group("host"), True, m.group("path"))
                return ("sftp", rest.split("/", 1)[0], True, rest)
            host = rest.split(":", 1)[0].split("/", 1)[0]
            return (proto, host or proto, True, rest)

    # Standard URL schemes: ssh://, https://, http://, rsync://, file://
    if "://" in raw:
        parsed = urlparse(raw)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        if scheme in ("ssh", "sftp"):
            return (scheme, host, True, parsed.path)
        if scheme == "https":
            return ("https", host, True, parsed.path)
        if scheme == "http":
            return ("http", host, False, parsed.path)
        if scheme == "rsync":
            return ("rsync-daemon", host, False, parsed.path)
        if scheme == "file":
            return ("local", "localhost", None, parsed.path)
        return (scheme, host, None, parsed.path)

    # Windows local path (e.g., C:\backups)
    if _WINDOWS_DRIVE_RE.match(raw):
        return ("local", "localhost", None, raw)

    # Rsync daemon double-colon syntax (host::module/path)
    m_daemon = _RSYNC_DAEMON_RE.match(raw)
    if m_daemon:
        return ("rsync-daemon", m_daemon.group("host"), False, m_daemon.group("module"))

    # SCP/SSH single-colon syntax (user@host:/path or host:/path)
    m_scp = _SCP_STYLE_RE.match(raw)
    if m_scp:
        return ("ssh", m_scp.group("host"), True, m_scp.group("path"))

    # PBS-style host:port/datastore or local path
    if raw.startswith(("/", "./", "../", "~")):
        return ("local", "localhost", None, raw)

    if ":" in raw and "/" in raw:
        host_part, path_part = raw.split("/", 1)
        host = host_part.split(":", 1)[0]
        if host and "." in host or ":" in host_part:
            return ("remote", host, None, "/" + path_part)

    return ("local", "localhost", None, raw)


def evaluate_colocation(
    evidence: BackupEvidence,
    repo_protocol: str = "",
    repo_path: str = "",
) -> None:
    """Populate same_host, same_disk, and offsite_present on BackupEvidence."""
    target = evidence.target
    src_host = normalize_host(evidence.source_host or target.source_host or target.hostname)
    tgt_host = normalize_host(evidence.target_host or target.target_host)

    # Infer target host from repository if not explicitly provided
    if not tgt_host and target.repository:
        proto, inferred_host, _, inferred_path = parse_repository_location(target.repository)
        if not repo_protocol:
            repo_protocol = proto
        if not repo_path:
            repo_path = inferred_path
        tgt_host = normalize_host(inferred_host)

    evidence.source_host = evidence.source_host or target.source_host or target.hostname
    evidence.target_host = evidence.target_host or target.target_host or tgt_host
    evidence.source_device = evidence.source_device or target.source_device
    evidence.target_device = evidence.target_device or target.target_device
    evidence.source_mount = evidence.source_mount or target.source_mount
    evidence.target_mount = evidence.target_mount or target.target_mount

    # Determine same_host
    if repo_protocol == "local" or tgt_host == "localhost":
        evidence.same_host = True
    elif src_host and tgt_host:
        if src_host == tgt_host or short_hostname(src_host) == short_hostname(tgt_host):
            evidence.same_host = True
        else:
            evidence.same_host = False
    elif tgt_host and repo_protocol in _CLOUD_PROTOCOLS:
        evidence.same_host = False

    # Determine same_disk
    if evidence.same_host is False:
        evidence.same_disk = False
    elif evidence.same_host is True:
        src_dev = extract_disk_base(evidence.source_device)
        tgt_dev = extract_disk_base(evidence.target_device)
        src_mnt = (evidence.source_mount or "").rstrip("/\\").lower()
        tgt_mnt = (evidence.target_mount or "").rstrip("/\\").lower()

        if src_dev and tgt_dev:
            evidence.same_disk = src_dev == tgt_dev
        elif src_mnt and tgt_mnt:
            evidence.same_disk = src_mnt == tgt_mnt
        else:
            # Check Windows drive letters or nested local paths
            repo_drive = extract_windows_drive(repo_path or target.repository)
            src_drives = {extract_windows_drive(p) for p in target.source_paths if extract_windows_drive(p)}
            if repo_drive and src_drives:
                evidence.same_disk = repo_drive in src_drives
            elif repo_path and target.source_paths:
                # If both source and repo live under the same root mount "/" without separate mount/device
                norm_repo = repo_path.rstrip("/")
                if norm_repo.startswith("/") and not tgt_dev and not tgt_mnt:
                    for sp in target.source_paths:
                        norm_sp = sp.rstrip("/")
                        if norm_repo == norm_sp or norm_repo.startswith(norm_sp + "/"):
                            evidence.same_disk = True
                            break
                    if evidence.same_disk is None and src_mnt == "/":
                        # Local path under / with no separate mount declared
                        if not norm_repo.startswith(("/mnt/", "/media/", "/backup", "/volumes/")):
                            evidence.same_disk = True

    # Determine offsite_present
    if target.offsite_copy is not None:
        evidence.offsite_present = bool(target.offsite_copy)
    elif evidence.offsite_present is None:
        if repo_protocol in _CLOUD_PROTOCOLS:
            evidence.offsite_present = True
        elif evidence.same_host is True:
            evidence.offsite_present = False


def parse_retention_flags(text: str, mechanism: str = "") -> RetentionPolicy:
    """Extract retention parameters from CLI commands, cron jobs, systemd units, or config files."""
    policy = RetentionPolicy(mechanism=mechanism)
    if not text:
        return policy

    patterns = {
        "keep_last": [
            r"--keep-last(?:=|\s+)(\d+)",
            r"keep[-_]last\s*[:=]\s*(\d+)",
        ],
        "keep_hourly": [
            r"--keep-hourly(?:=|\s+)(\d+)",
            r"(?:^|\s)-H\s+(\d+)",
            r"keep[-_]hourly\s*[:=]\s*(\d+)",
            r"retain\s+hourly\s+(\d+)",
        ],
        "keep_daily": [
            r"--keep-daily(?:=|\s+)(\d+)",
            r"(?:^|\s)-d\s+(\d+)",
            r"keep[-_]daily\s*[:=]\s*(\d+)",
            r"retain\s+daily\s+(\d+)",
        ],
        "keep_weekly": [
            r"--keep-weekly(?:=|\s+)(\d+)",
            r"(?:^|\s)-w\s+(\d+)",
            r"keep[-_]weekly\s*[:=]\s*(\d+)",
            r"retain\s+weekly\s+(\d+)",
        ],
        "keep_monthly": [
            r"--keep-monthly(?:=|\s+)(\d+)",
            r"(?:^|\s)-m\s+(\d+)",
            r"keep[-_]monthly\s*[:=]\s*(\d+)",
            r"retain\s+monthly\s+(\d+)",
        ],
        "keep_yearly": [
            r"--keep-yearly(?:=|\s+)(\d+)",
            r"(?:^|\s)-y\s+(\d+)",
            r"keep[-_]yearly\s*[:=]\s*(\d+)",
            r"retain\s+yearly\s+(\d+)",
        ],
    }

    found_any = False
    for attr, regexes in patterns.items():
        for regex in regexes:
            m = re.search(regex, text, re.IGNORECASE | re.MULTILINE)
            if m:
                setattr(policy, attr, int(m.group(1)))
                found_any = True
                break

    if found_any:
        policy.configured = True
    return policy


def scan_credential_issues(
    texts: list[tuple[str, str]],
    password_file: str = "",
) -> list[str]:
    """Detect hardcoded secrets in job scripts/configs or overly permissive password files."""
    issues: list[str] = []
    secret_patterns = [
        (
            re.compile(
                r"""(?:^|[\s;])(RESTIC_PASSWORD|BORG_PASSPHRASE|PBS_PASSWORD|RSYNC_PASSWORD)\s*=\s*['"]?([^\s'"$#]+)['"]?""",
                re.MULTILINE,
            ),
            "Hardcoded secret environment variable",
        ),
        (
            re.compile(r"""--password(?:=|\s+)['"]?([^\s'"$#]+)['"]?"""),
            "Inline --password argument in command",
        ),
    ]

    for source_name, content in texts:
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for pat, label in secret_patterns:
                m = pat.search(stripped)
                if m:
                    var_name = m.group(1) if pat.groups >= 2 else "--password"
                    val = m.group(2) if pat.groups >= 2 else m.group(1)
                    # Ignore obvious placeholders or variable expansions
                    if val.startswith(("$", "{", "<")) or val.upper() in ("CHANGEME", "REDACTED"):
                        continue
                    issues.append(f"{label} ({var_name}) found in {source_name}")

    if password_file:
        p = Path(password_file)
        if p.is_file() and os.name != "nt":
            try:
                mode = p.stat().st_mode
                if mode & (stat.S_IRGRP | stat.S_IROTH | stat.S_IWGRP | stat.S_IWOTH):
                    issues.append(
                        f"Password file '{password_file}' has overly broad permissions ({oct(stat.S_IMODE(mode))}); expected 0600."
                    )
            except OSError:
                pass

    return issues


def load_json_if_exists(path: Path) -> Any | None:
    if not path.is_file():
        return None
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def read_text_files(
    explicit_paths: list[str],
    bundle_dir: Path | None,
    subdir_names: tuple[str, ...] = ("jobs", "scripts", "cron", "systemd"),
    extensions: tuple[str, ...] = (".sh", ".cron", ".service", ".timer", ".conf", ".cfg", ".yaml", ".yml", ".toml", ".txt"),
) -> list[tuple[str, str]]:
    """Read explicit files plus matching files inside an offline bundle directory."""
    results: list[tuple[str, str]] = []
    seen: set[Path] = set()

    for raw_path in explicit_paths:
        p = Path(raw_path)
        if p.is_file() and p.resolve() not in seen:
            seen.add(p.resolve())
            try:
                results.append((p.name, p.read_text(encoding="utf-8", errors="replace")))
            except OSError:
                pass

    if bundle_dir and bundle_dir.is_dir():
        for sub in subdir_names:
            sub_path = bundle_dir / sub
            if sub_path.is_dir():
                for child in sorted(sub_path.iterdir()):
                    if child.is_file() and child.resolve() not in seen:
                        seen.add(child.resolve())
                        try:
                            results.append((f"{sub}/{child.name}", child.read_text(encoding="utf-8", errors="replace")))
                        except OSError:
                            pass
        for child in sorted(bundle_dir.iterdir()):
            if (
                child.is_file()
                and child.suffix.lower() in extensions
                and child.name.lower() not in ("metadata.json",)
                and child.resolve() not in seen
            ):
                seen.add(child.resolve())
                try:
                    results.append((child.name, child.read_text(encoding="utf-8", errors="replace")))
                except OSError:
                    pass

    return results


def run_command_safe(
    argv: list[str],
    env: dict[str, str] | None = None,
    timeout: int = 60,
    ssh_host: str | None = None,
) -> tuple[int, str, str]:
    """Run an external command without shell=True, optionally over SSH."""
    final_argv = list(argv)
    if ssh_host:
        remote_cmd = " ".join(shlex.quote(arg) for arg in argv)
        final_argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh_host, remote_cmd]

    run_env = os.environ.copy()
    if env:
        run_env.update(env)

    try:
        proc = subprocess.run(
            final_argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=run_env,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"Executable not found: {final_argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(final_argv)}"
    except OSError as exc:
        return 1, "", str(exc)


def local_machine_hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "localhost"


class BaseCollector(ABC):
    """Abstract base class for all backup backend collectors."""

    @abstractmethod
    def collect(self, target: BackupTargetConfig) -> BackupEvidence:
        """Collect normalized resilience evidence for a backup target."""
