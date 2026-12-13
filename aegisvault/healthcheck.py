"""Environment, configuration, ledger, and backend binary health-check for AegisVault."""

from __future__ import annotations

import importlib
import json
import platform
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .config import load_config
from .models import isoformat_utc, utc_now
from .restore import RestoreLedger


@dataclass
class CheckItem:
    name: str
    status: str  # "ok" | "warn" | "fail" | "info"
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass
class HealthReport:
    tool: str
    tool_version: str
    checked_at: str
    platform: str
    python_version: str
    overall_status: str  # "healthy" | "degraded" | "unhealthy"
    checks: list[CheckItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "tool_version": self.tool_version,
            "checked_at": self.checked_at,
            "platform": self.platform,
            "python_version": self.python_version,
            "overall_status": self.overall_status,
            "checks": [c.to_dict() for c in self.checks],
        }


def run_healthcheck(
    config_path: str | Path | None = None,
    *,
    repo_root: Path | None = None,
) -> HealthReport:
    """Run zero-dependency runtime, asset, config, ledger, and CLI backend health checks."""
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    checks: list[CheckItem] = []

    # 1. Python runtime version (>= 3.11 required for tomllib)
    vi = sys.version_info
    py_ver = f"{vi.major}.{vi.minor}.{vi.micro}"
    if (vi.major, vi.minor) >= (3, 11):
        checks.append(CheckItem("python_runtime", "ok", f"Python {py_ver} (>= 3.11 required)"))
    else:
        checks.append(CheckItem("python_runtime", "fail", f"Python {py_ver} is unsupported; Python 3.11+ required"))

    # 2. Required Python standard library modules
    missing_std: list[str] = []
    for mod in ("tomllib", "ssl", "urllib.request", "json", "hashlib", "unittest"):
        try:
            importlib.import_module(mod)
        except Exception:
            missing_std.append(mod)
    if not missing_std:
        checks.append(CheckItem("stdlib_modules", "ok", "All required stdlib modules available (zero external dependencies)"))
    else:
        checks.append(CheckItem("stdlib_modules", "fail", f"Missing required modules: {', '.join(missing_std)}"))

    # 3. Optional Desktop UI module (tkinter)
    try:
        tk = importlib.import_module("tkinter")
        checks.append(CheckItem("desktop_ui_tkinter", "ok", f"tkinter {getattr(tk, 'TkVersion', '')} available"))
    except Exception:
        checks.append(
            CheckItem("desktop_ui_tkinter", "info", "tkinter not installed (headless terminal UI fallback active)")
        )

    # 4. Brand assets integrity
    assets_dir = root / "assets"
    expected_assets = ("logo.svg", "logo-mark.svg", "icon-64.png", "icon-32.png", "aegisvault.ico")
    missing_assets = [name for name in expected_assets if not (assets_dir / name).is_file()]
    if not missing_assets:
        checks.append(CheckItem("brand_assets", "ok", f"All {len(expected_assets)} logo/icon assets present"))
    else:
        checks.append(CheckItem("brand_assets", "warn", f"Missing asset(s): {', '.join(missing_assets)}"))

    # 5. Configuration file & Restore Ledger validation
    resolved_cfg: Path | None = None
    if config_path:
        resolved_cfg = Path(config_path).resolve()
    elif (root / "aegisvault.toml").is_file():
        resolved_cfg = (root / "aegisvault.toml").resolve()

    if resolved_cfg is not None:
        try:
            cfg = load_config(resolved_cfg)
            checks.append(
                CheckItem(
                    "configuration",
                    "ok",
                    f"Loaded '{resolved_cfg.name}' ({len(cfg.targets)} target(s), fail-on={cfg.default_fail_on.value})",
                )
            )
            ledger = RestoreLedger(cfg.ledger_path)
            if ledger.exists():
                valid, errors = ledger.verify_integrity()
                if valid:
                    rec_count = len(ledger.load())
                    checks.append(
                        CheckItem("restore_ledger", "ok", f"SHA-256 hash chain valid ({rec_count} record(s))")
                    )
                else:
                    checks.append(CheckItem("restore_ledger", "fail", "; ".join(errors)))
            else:
                checks.append(
                    CheckItem("restore_ledger", "info", f"Ledger not initialized yet ({cfg.ledger_path})")
                )
        except Exception as exc:
            checks.append(CheckItem("configuration", "fail", f"Failed to parse '{resolved_cfg}': {exc}"))
    else:
        demo_cfg = root / "tests" / "fixtures" / "sample_aegisvault.toml"
        if demo_cfg.is_file():
            checks.append(
                CheckItem(
                    "configuration",
                    "info",
                    "No local 'aegisvault.toml' yet (bundled demo config ready; run 'init-config' to create one)",
                )
            )
        else:
            checks.append(CheckItem("configuration", "warn", "No configuration file found"))

    # 6. Optional live backup CLI binaries on PATH
    found_bins: list[str] = []
    missing_bins: list[str] = []
    for binary in ("restic", "borg", "proxmox-backup-client", "rsync", "ssh"):
        if shutil.which(binary):
            found_bins.append(binary)
        else:
            missing_bins.append(binary)

    if found_bins:
        detail = f"Available for live mode: {', '.join(found_bins)}"
        if missing_bins:
            detail += f" | Not on PATH (use offline/API/SSH mode): {', '.join(missing_bins)}"
        checks.append(CheckItem("live_cli_binaries", "ok", detail))
    else:
        checks.append(
            CheckItem(
                "live_cli_binaries",
                "info",
                "No local backup CLI binaries on PATH (offline bundles and PBS HTTPS API work without external binaries)",
            )
        )

    has_fail = any(c.status == "fail" for c in checks)
    has_warn = any(c.status == "warn" for c in checks)
    overall = "unhealthy" if has_fail else ("degraded" if has_warn else "healthy")

    return HealthReport(
        tool="aegisvault",
        tool_version=__version__,
        checked_at=isoformat_utc(utc_now()) or "",
        platform=f"{platform.system()} {platform.release()}",
        python_version=py_ver,
        overall_status=overall,
        checks=checks,
    )


def render_healthcheck_terminal(report: HealthReport) -> str:
    lines = [
        f"AegisVault v{report.tool_version} - Health Check",
        "=" * 46,
        f"Status   : {report.overall_status.upper()}",
        f"Platform : {report.platform} | Python {report.python_version}",
        f"Checked  : {report.checked_at}",
        "",
    ]
    for c in report.checks:
        tag = f"[{c.status.upper():4s}]"
        lines.append(f"{tag} {c.name:20s} : {c.detail}")
    return "\n".join(lines) + "\n"


def render_healthcheck_json(report: HealthReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"
