#!/usr/bin/env python3
"""Standalone AegisVault environment, config, and ledger health-check script."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aegisvault.healthcheck import (
    render_healthcheck_json,
    render_healthcheck_terminal,
    run_healthcheck,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AegisVault environment and configuration health checks.")
    parser.add_argument("-c", "--config", default=None, help="Optional path to aegisvault.toml to validate.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON format.")
    args = parser.parse_args(argv)

    report = run_healthcheck(config_path=args.config, repo_root=REPO_ROOT)
    if args.as_json:
        sys.stdout.write(render_healthcheck_json(report))
    else:
        sys.stdout.write(render_healthcheck_terminal(report))
    return 0 if report.overall_status != "unhealthy" else 2


if __name__ == "__main__":
    raise SystemExit(main())
