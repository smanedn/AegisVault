#!/usr/bin/env python3
"""Run AegisVault with its default configuration (cross-platform, zero-dependency).

Uses 'aegisvault.toml' in the repository root if present, otherwise falls back
to the bundled multi-backend demo configuration ('tests/fixtures/sample_aegisvault.toml').

Examples:
    python run.py
    python run.py audit --format markdown
    python run.py verify-restore --target app-restic
    python run.py rules
    python run.py init-config
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
LOCAL_CONFIG = REPO_ROOT / "aegisvault.toml"
DEMO_CONFIG = REPO_ROOT / "tests" / "fixtures" / "sample_aegisvault.toml"
CONFIG_COMMANDS = {"audit", "verify-restore", "ledger"}


def _has_config_flag(args: list[str]) -> bool:
    for arg in args:
        if arg in ("-c", "--config") or arg.startswith("--config="):
            return True
    return False


def _resolve_default_config() -> Path:
    if LOCAL_CONFIG.is_file():
        return LOCAL_CONFIG
    sys.stderr.write(
        "[AegisVault] No local 'aegisvault.toml' found; using bundled default demo config.\n"
        "[AegisVault] Tip: run 'python run.py init-config' to generate your own aegisvault.toml.\n\n"
    )
    return DEMO_CONFIG


def main(argv: list[str] | None = None) -> int:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))

    from aegisvault.cli import main as cli_main

    raw_args = list(sys.argv[1:] if argv is None else argv)

    # Default to `audit` when no subcommand is given or only flags are passed
    if not raw_args or raw_args[0].startswith("-"):
        if raw_args and raw_args[0] in ("-h", "--help", "--version"):
            return cli_main(raw_args)
        command = "audit"
        rest = raw_args
    else:
        command = raw_args[0]
        rest = raw_args[1:]

    final_args = [command]
    if command in CONFIG_COMMANDS and not _has_config_flag(rest):
        final_args.extend(["--config", str(_resolve_default_config())])
    final_args.extend(rest)

    return cli_main(final_args)


if __name__ == "__main__":
    raise SystemExit(main())
