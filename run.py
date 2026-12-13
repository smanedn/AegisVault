#!/usr/bin/env python3
"""Run AegisVault with its default configuration (cross-platform, zero-dependency).

Behavior:
  - With NO arguments: launches the interactive Configuration & Settings UI
    preloaded with 'aegisvault.toml' (or the bundled demo configuration if
    'aegisvault.toml' does not exist yet).
  - With CLI arguments (e.g. 'audit', 'verify-restore', 'ledger', 'rules',
    'init-config', or flags like '--format json'): runs the CLI directly.

Examples:
    python run.py                                  # Opens Configuration & Settings UI
    python run.py ui --config my-backups.toml      # Opens UI with a specific config
    python run.py audit                            # Runs CLI audit with default config
    python run.py audit --format markdown
    python run.py verify-restore --target app-restic
    python run.py rules
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
LOCAL_CONFIG = REPO_ROOT / "aegisvault.toml"
DEMO_CONFIG = REPO_ROOT / "tests" / "fixtures" / "sample_aegisvault.toml"
CONFIG_COMMANDS = {"audit", "verify-restore", "ledger", "ui", "history", "notify-test"}


def _has_config_flag(args: list[str]) -> bool:
    for arg in args:
        if arg in ("-c", "--config") or arg.startswith("--config="):
            return True
    return False


def _resolve_default_config(*, quiet: bool = False) -> Path:
    if LOCAL_CONFIG.is_file():
        return LOCAL_CONFIG
    if not quiet:
        sys.stderr.write(
            "[AegisVault] No local 'aegisvault.toml' found; using bundled default demo config.\n"
            "[AegisVault] Tip: run 'python run.py init-config' or use Save As in the UI to create aegisvault.toml.\n\n"
        )
    return DEMO_CONFIG


def build_cli_args(raw_args: list[str], *, quiet: bool = False) -> list[str]:
    """Translate launcher arguments into normalized AegisVault CLI arguments."""
    if not raw_args:
        return ["ui", "--config", str(_resolve_default_config(quiet=True))]

    if raw_args[0] in ("-h", "--help", "--version"):
        return list(raw_args)

    if raw_args[0].startswith("-"):
        command = "audit"
        rest = list(raw_args)
    else:
        command = raw_args[0]
        rest = list(raw_args[1:])

    final_args = [command]
    if command in CONFIG_COMMANDS and not _has_config_flag(rest):
        final_args.extend(["--config", str(_resolve_default_config(quiet=(quiet or command == "ui")))])
    final_args.extend(rest)
    return final_args


def main(argv: list[str] | None = None) -> int:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))

    from aegisvault.cli import main as cli_main

    raw_args = list(sys.argv[1:] if argv is None else argv)
    return cli_main(build_cli_args(raw_args))


if __name__ == "__main__":
    raise SystemExit(main())
