"""Command-line interface for AegisVault."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import EXAMPLE_CONFIG_TOML, load_config
from .engine import run_audit
from .healthcheck import render_healthcheck_json, render_healthcheck_terminal, run_healthcheck
from .history import AuditHistoryStore
from .models import RestoreDrillRecord, Severity, isoformat_utc, utc_now
from .notifications import dispatch_notifications
from .reporters import render_html, render_json, render_markdown, render_sarif, render_terminal
from .restore import RestoreLedger, run_restore_drill
from .rules import list_rule_descriptors


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegisvault",
        description="AegisVault — Zero-dependency Backup Resilience Auditor for restic, borg, PBS, and rsync.",
    )
    parser.add_argument("--version", action="version", version=f"aegisvault {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Audit backup targets for freshness, encryption, isolation, retention, and restore testing.")
    p_audit.add_argument("-c", "--config", required=True, help="Path to aegisvault.toml configuration file.")
    p_audit.add_argument("-t", "--target", action="append", dest="targets", help="Filter to specific target ID(s). Can be repeated.")
    p_audit.add_argument(
        "-f", "--format",
        choices=("terminal", "json", "markdown", "sarif", "html"),
        default="terminal",
        help="Output report format (default: terminal).",
    )
    p_audit.add_argument("-o", "--output", help="Write report to a file instead of stdout.")
    p_audit.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default=None,
        help="Exit with code 2 when any finding meets or exceeds this severity (default: from config).",
    )
    p_audit.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal output.")
    p_audit.add_argument(
        "--aegisinfra-report",
        action="append",
        dest="aegisinfra_reports",
        help="Path to an AegisInfra JSON report for exposure x resilience correlation. Can be repeated.",
    )
    hist_grp = p_audit.add_mutually_exclusive_group()
    hist_grp.add_argument("--record-history", action="store_true", default=None, help="Append this audit run to the drift history JSONL file.")
    hist_grp.add_argument("--no-history", action="store_true", help="Do not record this audit run in the drift history JSONL file.")
    p_audit.add_argument("--fail-on-regression", action="store_true", help="Exit with code 2 if audit drift shows a regression.")
    p_audit.add_argument("--notify", action="store_true", help="Dispatch configured notifications matching trigger policies.")
    p_audit.add_argument("--notify-dry-run", action="store_true", help="Evaluate notification rules and build payloads without sending.")

    # verify-restore
    p_verify = sub.add_parser("verify-restore", help="Execute a safe, non-destructive sandbox restore drill and update the restore ledger.")
    p_verify.add_argument("-c", "--config", required=True, help="Path to aegisvault.toml configuration file.")
    p_verify.add_argument("-t", "--target", action="append", dest="targets", help="Target ID(s) to drill (default: all targets).")
    p_verify.add_argument("--snapshot", default="latest", help="Snapshot/archive ID to restore (default: latest).")
    p_verify.add_argument("--dry-run", action="store_true", help="Simulate the drill without restoring files or updating the ledger.")
    p_verify.add_argument("-f", "--format", choices=("terminal", "json"), default="terminal", help="Output format.")

    # ledger
    p_ledger = sub.add_parser("ledger", help="Inspect, verify integrity of, or record manual entries in the restore drill ledger.")
    p_ledger.add_argument("-c", "--config", required=True, help="Path to aegisvault.toml configuration file.")
    p_ledger.add_argument("--verify", action="store_true", help="Verify SHA-256 hash-chain integrity of the ledger.")
    p_ledger.add_argument("--record-manual", action="store_true", help="Append a manual restore drill attestation record.")
    p_ledger.add_argument("--target", help="Target ID (required with --record-manual).")
    p_ledger.add_argument("--snapshot", default="manual", help="Snapshot ID tested (with --record-manual).")
    p_ledger.add_argument("--status", choices=("passed", "failed"), default="passed", help="Drill outcome (with --record-manual).")
    p_ledger.add_argument("--drill-type", choices=("full_restore_drill", "canary_restore"), default="full_restore_drill")
    p_ledger.add_argument("--rto-seconds", type=float, default=0.0, help="Measured recovery time in seconds.")
    p_ledger.add_argument("--files-verified", type=int, default=1, help="Number of verified files or VMs.")
    p_ledger.add_argument("--notes", default="", help="Free-text attestation notes.")
    p_ledger.add_argument("-f", "--format", choices=("terminal", "json"), default="terminal", help="Output format.")

    # init-config
    p_init = sub.add_parser("init-config", help="Generate a starter aegisvault.toml configuration file.")
    p_init.add_argument("-o", "--output", default="aegisvault.toml", help="Output file path (default: aegisvault.toml).")
    p_init.add_argument("--force", action="store_true", help="Overwrite if the file already exists.")

    # rules
    p_rules = sub.add_parser("rules", help="List all built-in AegisVault resilience audit rules.")
    p_rules.add_argument("-f", "--format", choices=("terminal", "json"), default="terminal", help="Output format.")

    # ui
    p_ui = sub.add_parser("ui", help="Launch the interactive Configuration & Settings UI.")
    p_ui.add_argument("-c", "--config", default=None, help="Optional path to aegisvault.toml to open on startup.")

    # healthcheck
    p_hc = sub.add_parser("healthcheck", help="Verify Python runtime, assets, configuration, restore ledger, and backend CLI availability.")
    p_hc.add_argument("-c", "--config", default=None, help="Optional path to aegisvault.toml to validate.")
    p_hc.add_argument("-f", "--format", choices=("terminal", "json"), default="terminal", help="Output format.")

    # history
    p_hist = sub.add_parser("history", help="Inspect recent audit runs from the persistent JSONL drift history.")
    p_hist.add_argument("-c", "--config", required=True, help="Path to aegisvault.toml configuration file.")
    p_hist.add_argument("--limit", type=int, default=10, help="Maximum number of recent runs to display (default: 10).")
    p_hist.add_argument("-f", "--format", choices=("terminal", "json"), default="terminal", help="Output format.")

    # notify-test
    p_notify = sub.add_parser("notify-test", help="Test configured notification channels against a live/demo audit.")
    p_notify.add_argument("-c", "--config", required=True, help="Path to aegisvault.toml configuration file.")
    p_notify.add_argument("--channel", action="append", dest="channels", help="Filter to specific notification channel ID(s).")
    p_notify.add_argument("--dry-run", action="store_true", help="Build payloads and evaluate rules without sending HTTP/SMTP requests.")
    p_notify.add_argument("-f", "--format", choices=("terminal", "json"), default="terminal", help="Output format.")

    return parser


def _cmd_audit(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    rec_hist: bool | None = None
    if args.record_history:
        rec_hist = True
    elif args.no_history:
        rec_hist = False

    report = run_audit(
        cfg,
        target_ids=args.targets,
        aegisinfra_reports=args.aegisinfra_reports,
        record_history=rec_hist,
    )

    use_color = (not args.no_color) and (not args.output) and sys.stdout.isatty()
    if args.format == "terminal":
        rendered = render_terminal(report, use_color=use_color)
    elif args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    elif args.format == "sarif":
        rendered = render_sarif(report, config_uri=Path(args.config).name)
    elif args.format == "html":
        rendered = render_html(report)
    else:
        raise ValueError(f"Unsupported format: {args.format}")

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.notify or args.notify_dry_run:
        notif_results = dispatch_notifications(
            cfg.notifications,
            report,
            dry_run=bool(args.notify_dry_run),
        )
        stream = sys.stdout if (args.format == "terminal" or args.output) else sys.stderr
        if not notif_results:
            stream.write("[Notifications] No notification channels configured.\n")
        else:
            for nr in notif_results:
                state = "DRY-RUN" if nr.dry_run and nr.triggered else ("SENT" if nr.sent else ("SKIPPED" if not nr.triggered else "FAILED"))
                stream.write(f"[Notify:{state}] {nr.channel_id} ({nr.channel_type}) - {nr.message}\n")

    if report.ledger_valid is False:
        return 2

    if args.fail_on_regression and report.drift and report.drift.regressed:
        return 2

    fail_on_raw = args.fail_on if args.fail_on is not None else cfg.default_fail_on.value
    if fail_on_raw == "none":
        return 0
    threshold = Severity.from_str(fail_on_raw)
    if any(f.severity.rank >= threshold.rank for f in report.findings):
        return 2
    if report.correlation and any(
        cr.risk_level.rank >= threshold.rank for cr in report.correlation.compound_risks
    ):
        return 2
    return 0


def _cmd_verify_restore(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    selected_ids = set(args.targets) if args.targets else None
    targets = [t for t in cfg.targets if selected_ids is None or t.id in selected_ids]
    if selected_ids is not None:
        missing = selected_ids - {t.id for t in targets}
        if missing:
            raise ValueError(f"Unknown target id(s): {', '.join(sorted(missing))}")

    ledger = RestoreLedger(cfg.ledger_path)
    results: list[RestoreDrillRecord] = []
    for target in targets:
        rec = run_restore_drill(
            target,
            ledger=None if args.dry_run else ledger,
            dry_run=args.dry_run,
            snapshot_id=args.snapshot,
        )
        results.append(rec)

    if args.format == "json":
        payload = {
            "dry_run": args.dry_run,
            "ledger_path": cfg.ledger_path,
            "drills": [r.to_dict() for r in results],
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        for r in results:
            tag = "PASS" if r.status == "passed" else "FAIL"
            sys.stdout.write(
                f"[{tag}] {r.target_id} ({r.backend}) | {r.drill_type} | "
                f"files={r.files_verified} bytes={r.bytes_restored} rto={r.rto_seconds:.3f}s | {r.notes}\n"
            )

    return 0 if all(r.status == "passed" for r in results) else 2


def _cmd_ledger(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ledger = RestoreLedger(cfg.ledger_path)

    if args.record_manual:
        if not args.target:
            raise ValueError("--target is required when using --record-manual.")
        target_cfg = next((t for t in cfg.targets if t.id == args.target), None)
        if target_cfg is None:
            raise ValueError(f"Unknown target id '{args.target}'.")
        rec = RestoreDrillRecord(
            record_id=f"manual-{uuid.uuid4().hex[:12]}",
            target_id=target_cfg.id,
            backend=target_cfg.backend.value,
            timestamp=utc_now(),
            snapshot_id=args.snapshot,
            drill_type=args.drill_type,
            status=args.status,
            files_verified=args.files_verified,
            bytes_restored=0,
            rto_seconds=args.rto_seconds,
            checksum_verified=(args.status == "passed"),
            notes=args.notes or "Manual restore drill attestation.",
        )
        ledger.append(rec)
        if args.format == "json":
            sys.stdout.write(json.dumps(rec.to_dict(), indent=2) + "\n")
        else:
            sys.stdout.write(f"Recorded manual drill '{rec.record_id}' for '{rec.target_id}' ({rec.status}).\n")
        return 0

    valid, errors = ledger.verify_integrity()
    records = ledger.load() if valid else []

    if args.format == "json":
        payload = {
            "ledger_path": cfg.ledger_path,
            "valid": valid,
            "errors": errors,
            "record_count": len(records),
            "records": [r.to_dict() for r in records],
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        status_str = "VALID" if valid else "TAMPERED / INVALID"
        sys.stdout.write(f"Restore Ledger: {cfg.ledger_path} [{status_str}] ({len(records)} record(s))\n")
        for err in errors:
            sys.stdout.write(f"  ERROR: {err}\n")
        for r in records:
            sys.stdout.write(
                f"  - {isoformat_utc(r.timestamp)} | {r.target_id} ({r.backend}) | "
                f"{r.status.upper()} | {r.drill_type} | rto={r.rto_seconds:.2f}s | {r.notes}\n"
            )

    return 0 if valid else 2


def _cmd_init_config(args: argparse.Namespace) -> int:
    out_path = Path(args.output)
    if out_path.exists() and not args.force:
        sys.stderr.write(f"Error: '{out_path}' already exists. Use --force to overwrite.\n")
        return 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(EXAMPLE_CONFIG_TOML, encoding="utf-8")
    sys.stdout.write(f"Created starter configuration at {out_path}\n")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    descriptors = list_rule_descriptors()
    if args.format == "json":
        payload = [
            {
                "rule_id": d.rule_id,
                "category": d.category.value,
                "default_severity": d.default_severity.value,
                "title": d.title,
                "description": d.description,
            }
            for d in descriptors
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(f"{'RULE ID':12s} {'CATEGORY':12s} {'SEVERITY':10s} TITLE\n")
        sys.stdout.write("-" * 80 + "\n")
        for d in descriptors:
            sys.stdout.write(
                f"{d.rule_id:12s} {d.category.value:12s} {d.default_severity.value.upper():10s} {d.title}\n"
            )
    return 0


def _cmd_history(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    store = AuditHistoryStore(cfg.history_path, max_entries=cfg.history_max_entries)
    entries = store.load_entries(limit=args.limit)

    if args.format == "json":
        payload = {
            "history_path": cfg.history_path,
            "entry_count": len(entries),
            "entries": entries,
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(f"Audit History: {cfg.history_path} ({len(entries)} entry/entries shown)\n")
        if not entries:
            sys.stdout.write("  No audit history entries recorded yet. Run 'audit --record-history'.\n")
            return 0
        sys.stdout.write(f"{'TIMESTAMP':28s} {'SCORE':10s} {'TARGETS':8s} {'CRIT':6s} {'HIGH':6s} {'MED':6s}\n")
        sys.stdout.write("-" * 72 + "\n")
        for item in entries:
            sev = item.get("severity_counts", {})
            score_str = f"{item.get('resilience_score', 0)} ({item.get('grade', '?')})"
            sys.stdout.write(
                f"{str(item.get('generated_at', ''))[:28]:28s} {score_str:10s} "
                f"{str(item.get('targets_audited', 0)):8s} "
                f"{str(sev.get('critical', 0)):6s} {str(sev.get('high', 0)):6s} {str(sev.get('medium', 0)):6s}\n"
            )
    return 0


def _cmd_notify_test(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    report = run_audit(cfg, compare_history=True, record_history=False)
    results = dispatch_notifications(
        cfg.notifications,
        report,
        dry_run=bool(args.dry_run),
        force=True,
        channel_ids=args.channels,
    )

    if args.format == "json":
        sys.stdout.write(json.dumps({"results": [r.to_dict() for r in results]}, indent=2) + "\n")
    else:
        if not results:
            sys.stdout.write("No matching notification channels configured.\n")
            return 0
        for r in results:
            tag = "DRY-RUN" if r.dry_run else ("SENT" if r.sent else "FAIL")
            sys.stdout.write(f"[{tag}] {r.channel_id} ({r.channel_type}) | {r.message}\n")

    if not args.dry_run and any(r.triggered and not r.sent for r in results):
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            return _cmd_audit(args)
        if args.command == "verify-restore":
            return _cmd_verify_restore(args)
        if args.command == "ledger":
            return _cmd_ledger(args)
        if args.command == "init-config":
            return _cmd_init_config(args)
        if args.command == "rules":
            return _cmd_rules(args)
        if args.command == "ui":
            from .ui import launch_ui

            return launch_ui(args.config)
        if args.command == "healthcheck":
            report = run_healthcheck(config_path=args.config)
            if args.format == "json":
                sys.stdout.write(render_healthcheck_json(report))
            else:
                sys.stdout.write(render_healthcheck_terminal(report))
            return 0 if report.overall_status != "unhealthy" else 2
        if args.command == "history":
            return _cmd_history(args)
        if args.command == "notify-test":
            return _cmd_notify_test(args)
        parser.print_help()
        return 1
    except (FileNotFoundError, ValueError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
