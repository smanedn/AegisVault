"""Zero-dependency Configuration & Settings UI for AegisVault (stdlib tkinter + headless fallback)."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config import load_config, save_config
from .engine import run_audit
from .models import (
    AuditConfig,
    AuditReport,
    BackendType,
    BackupTargetConfig,
    RestoreConfig,
    Severity,
    ThresholdsConfig,
)
from .notifications import dispatch_notifications
from .reporters import render_html, render_json, render_markdown, render_sarif, render_terminal
from .restore import RestoreLedger, run_restore_drill

BACKEND_OPTION_TEMPLATES: dict[str, dict[str, Any]] = {
    "restic": {
        "password_env": "RESTIC_PASSWORD",
        "job_files": ["/etc/systemd/system/restic-backup.service"],
    },
    "borg": {
        "password_env": "BORG_PASSPHRASE",
        "job_files": ["/etc/borgmatic/config.yaml"],
    },
    "pbs": {
        "pbs_url": "https://pbs-01.internal:8007",
        "pbs_datastore": "prod-datastore",
        "pbs_token_id": "audit@pbs!aegisvault",
        "pbs_token_secret_env": "PBS_API_SECRET",
        "pbs_insecure": False,
    },
    "rsync": {
        "job_files": ["/etc/cron.d/rsync-backup"],
        "log_files": ["/var/log/rsync-backup.log"],
    },
}


def _bool_to_tri(val: bool | None) -> str:
    if val is True:
        return "true"
    if val is False:
        return "false"
    return "auto"


def _tri_to_bool(val: str) -> bool | None:
    cleaned = val.strip().lower()
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    return None


def _default_blank_config(base_dir: Path) -> AuditConfig:
    return AuditConfig(
        ledger_path=str((base_dir / ".aegisvault" / "restore-ledger.json").resolve()),
        default_fail_on=Severity.HIGH,
        thresholds=ThresholdsConfig(),
        targets=[
            BackupTargetConfig(
                id="new-target-1",
                name="Primary Backup Target",
                backend=BackendType.RESTIC,
                mode="offline",
                asset_id="asset-01",
                hostname="server-01.internal",
                environment="production",
                criticality="high",
                source_host="server-01.internal",
                source_paths=["/srv/data"],
                repository="s3:s3.example.com/backups/server-01",
                target_host="s3.example.com",
            )
        ],
        base_dir=str(base_dir.resolve()),
    )


def _run_headless_menu(config_path: Path | None) -> int:
    """Interactive terminal fallback when no GUI display is available."""
    active_path = config_path
    if active_path and active_path.is_file():
        cfg = load_config(active_path)
    else:
        cfg = _default_blank_config(Path.cwd())

    while True:
        sys.stdout.write("\n=== AegisVault Settings & Runner (Terminal Mode) ===\n")
        sys.stdout.write(f"Config : {active_path or '(unsaved)'} | Targets: {len(cfg.targets)}\n")
        sys.stdout.write(
            f"Audit  : fail_on={cfg.default_fail_on.value} | ledger={cfg.ledger_path}\n"
            f"RPO(h) : warn={cfg.thresholds.warn_age_hours} high={cfg.thresholds.high_age_hours} "
            f"critical={cfg.thresholds.critical_age_hours} | restore_max_days={cfg.thresholds.restore_max_age_days}\n"
        )
        sys.stdout.write(
            "\n[1] Run Audit\n"
            "[2] Edit Thresholds & Fail-On\n"
            "[3] List Targets\n"
            "[4] Run Safe Restore Drill\n"
            "[5] Verify Restore Ledger\n"
            "[6] Save Config\n"
            "[0] Exit\n"
        )
        try:
            choice = input("Select option: ").strip()
        except EOFError:
            return 0

        if choice == "0":
            return 0
        if choice == "1":
            report = run_audit(cfg)
            sys.stdout.write("\n" + render_terminal(report, use_color=sys.stdout.isatty()) + "\n")
        elif choice == "2":
            val = input(f"Default fail-on [{cfg.default_fail_on.value}]: ").strip()
            if val:
                cfg.default_fail_on = Severity.from_str(val)
            for attr, label in (
                ("warn_age_hours", "Warn age (hours)"),
                ("high_age_hours", "High age (hours)"),
                ("critical_age_hours", "Critical age (hours)"),
                ("restore_max_age_days", "Max restore drill age (days)"),
            ):
                cur = getattr(cfg.thresholds, attr)
                raw = input(f"{label} [{cur}]: ").strip()
                if raw:
                    cast = int if attr.endswith("_days") else float
                    setattr(cfg.thresholds, attr, cast(raw))
        elif choice == "3":
            for idx, t in enumerate(cfg.targets, start=1):
                sys.stdout.write(f"  {idx}. {t.id} ({t.backend.value}, {t.mode}) -> {t.repository}\n")
        elif choice == "4":
            tid = input("Target ID (blank for all): ").strip()
            ledger = RestoreLedger(cfg.ledger_path)
            selected = [t for t in cfg.targets if not tid or t.id == tid]
            for t in selected:
                rec = run_restore_drill(t, ledger=ledger)
                sys.stdout.write(f"  [{rec.status.upper()}] {rec.target_id}: {rec.notes}\n")
        elif choice == "5":
            valid, errs = RestoreLedger(cfg.ledger_path).verify_integrity()
            sys.stdout.write(f"Ledger valid: {valid}\n")
            for e in errs:
                sys.stdout.write(f"  - {e}\n")
        elif choice == "6":
            out = input(f"Save path [{active_path or 'aegisvault.toml'}]: ").strip()
            target_path = Path(out) if out else (active_path or Path("aegisvault.toml"))
            saved = save_config(cfg, target_path)
            active_path = saved
            sys.stdout.write(f"Saved to {saved}\n")


def launch_ui(config_path: str | Path | None = None) -> int:
    """Launch the AegisVault desktop Configuration & Settings UI (falls back to terminal if headless)."""
    resolved = Path(config_path).resolve() if config_path else None
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except Exception:
        return _run_headless_menu(resolved)

    try:
        root = tk.Tk()
    except tk.TclError:
        return _run_headless_menu(resolved)

    app = AegisVaultApp(root, initial_config=resolved, tk_mod=tk, ttk_mod=ttk, filedialog_mod=filedialog, messagebox_mod=messagebox)
    root.mainloop()
    return app.exit_code


class AegisVaultApp:
    """Tkinter/ttk Configuration, Settings, Audit, and Restore Drill application."""

    def __init__(
        self,
        root: Any,
        *,
        initial_config: Path | None,
        tk_mod: Any,
        ttk_mod: Any,
        filedialog_mod: Any,
        messagebox_mod: Any,
    ) -> None:
        self.root = root
        self.tk = tk_mod
        self.ttk = ttk_mod
        self.filedialog = filedialog_mod
        self.messagebox = messagebox_mod
        self.exit_code = 0

        self.config_path: Path | None = initial_config
        self.config: AuditConfig = self._load_initial_config(initial_config)
        self.last_report: AuditReport | None = None
        self.selected_target_index: int | None = None
        self._loading_target_form = False

        self.root.title(f"AegisVault v{__version__} — Backup Resilience Auditor")
        self.root.geometry("1160x760")
        self.root.minsize(940, 620)
        self._window_icon_img: Any = None
        self._header_logo_img: Any = None

        self._load_brand_icons()
        self._configure_style()
        self._build_layout()
        self._populate_general_tab()
        self._refresh_target_list(select_index=0 if self.config.targets else None)
        self._set_status(
            f"Loaded {len(self.config.targets)} target(s) from "
            f"{self.config_path.name if self.config_path else 'unsaved config'}."
        )

    def _load_initial_config(self, path: Path | None) -> AuditConfig:
        if path and path.is_file():
            try:
                return load_config(path)
            except Exception as exc:
                self.messagebox.showwarning("Configuration Warning", f"Could not load '{path}':\n{exc}")
        return _default_blank_config(Path.cwd())

    def _load_brand_icons(self) -> None:
        assets_dir = Path(__file__).resolve().parent.parent / "assets"
        ico_path = assets_dir / "aegisvault.ico"
        png_64 = assets_dir / "icon-64.png"
        png_32 = assets_dir / "icon-32.png"

        if sys.platform.startswith("win") and ico_path.is_file():
            try:
                self.root.iconbitmap(default=str(ico_path))
            except Exception:
                pass

        if png_64.is_file():
            try:
                self._window_icon_img = self.tk.PhotoImage(file=str(png_64))
                self.root.iconphoto(True, self._window_icon_img)
            except Exception:
                self._window_icon_img = None

        if png_32.is_file():
            try:
                self._header_logo_img = self.tk.PhotoImage(file=str(png_32))
            except Exception:
                self._header_logo_img = None

    def _configure_style(self) -> None:
        style = self.ttk.Style(self.root)
        available = style.theme_names()
        for preferred in ("clam", "vista", "xpnative", "default"):
            if preferred in available:
                style.theme_use(preferred)
                break

        self.root.configure(bg="#F3F5F8")
        style.configure("TFrame", background="#F3F5F8")
        style.configure("Card.TFrame", background="#FFFFFF", relief="solid", borderwidth=1)
        style.configure("TLabel", background="#F3F5F8", foreground="#1E293B", font=("Segoe UI", 9))
        style.configure("Card.TLabel", background="#FFFFFF", foreground="#1E293B", font=("Segoe UI", 9))
        style.configure("Section.TLabel", background="#FFFFFF", foreground="#0F172A", font=("Segoe UI", 10, "bold"))
        style.configure("Muted.TLabel", background="#F3F5F8", foreground="#64748B", font=("Segoe UI", 8))
        style.configure("Header.TFrame", background="#0F172A")
        style.configure("HeaderTitle.TLabel", background="#0F172A", foreground="#F8FAFC", font=("Segoe UI", 13, "bold"))
        style.configure("HeaderSub.TLabel", background="#0F172A", foreground="#94A3B8", font=("Segoe UI", 9))
        style.configure("Accent.TButton", font=("Segoe UI", 9, "bold"), padding=(10, 5))
        style.configure("TButton", font=("Segoe UI", 9), padding=(8, 4))
        style.configure("TNotebook.Tab", font=("Segoe UI", 9, "bold"), padding=(12, 6))
        style.configure("Treeview", font=("Segoe UI", 9), rowheight=24)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

    def _build_layout(self) -> None:
        tk = self.tk
        ttk = self.ttk

        # Top banner
        header = ttk.Frame(self.root, style="Header.TFrame", padding=(14, 10))
        header.pack(fill="x")
        if self._header_logo_img is not None:
            ttk.Label(header, image=self._header_logo_img, style="HeaderTitle.TLabel").pack(side="left", padx=(0, 10))
        ttk.Label(header, text=f"AegisVault v{__version__}", style="HeaderTitle.TLabel").pack(side="left")
        ttk.Label(
            header,
            text="  |  Backup Resilience Auditor — Configuration & Settings",
            style="HeaderSub.TLabel",
        ).pack(side="left")

        # Config file & action toolbar
        toolbar = ttk.Frame(self.root, padding=(12, 8))
        toolbar.pack(fill="x")

        ttk.Label(toolbar, text="Config file:").pack(side="left")
        self.var_config_path = tk.StringVar(value=str(self.config_path or ""))
        ttk.Entry(toolbar, textvariable=self.var_config_path, width=48).pack(side="left", padx=(6, 4), fill="x", expand=True)
        ttk.Button(toolbar, text="Open...", command=self._on_open_config).pack(side="left", padx=2)
        ttk.Button(toolbar, text="New Default", command=self._on_new_config).pack(side="left", padx=2)
        ttk.Button(toolbar, text="Save", command=self._on_save_config).pack(side="left", padx=2)
        ttk.Button(toolbar, text="Save As...", command=self._on_save_config_as).pack(side="left", padx=(2, 10))

        ttk.Separator(toolbar, orient="vertical").pack(side="left", fill="y", padx=4)
        ttk.Button(toolbar, text="Run Audit", style="Accent.TButton", command=self._on_run_audit).pack(side="left", padx=3)
        ttk.Button(toolbar, text="Verify Restore Drill", command=self._on_run_restore_drill).pack(side="left", padx=3)
        ttk.Button(toolbar, text="Verify Ledger", command=self._on_verify_ledger).pack(side="left", padx=3)
        ttk.Button(toolbar, text="Test Notifications", command=self._on_test_notifications).pack(side="left", padx=3)
        ttk.Button(toolbar, text="Export Report...", command=self._on_export_report).pack(side="left", padx=3)

        # Notebook tabs
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(2, 6))

        self.tab_general = ttk.Frame(self.notebook, padding=12)
        self.tab_targets = ttk.Frame(self.notebook, padding=10)
        self.tab_results = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(self.tab_general, text="1. General & Thresholds")
        self.notebook.add(self.tab_targets, text="2. Backup Targets")
        self.notebook.add(self.tab_results, text="3. Audit & Restore Results")

        self._build_general_tab()
        self._build_targets_tab()
        self._build_results_tab()

        # Bottom status bar
        status_bar = ttk.Frame(self.root, padding=(12, 4))
        status_bar.pack(fill="x", side="bottom")
        self.var_status = tk.StringVar(value="Ready.")
        ttk.Label(status_bar, textvariable=self.var_status, style="Muted.TLabel").pack(side="left")

    # ------------------------------------------------------------------
    # Tab 1: General & Thresholds
    # ------------------------------------------------------------------
    def _build_general_tab(self) -> None:
        tk = self.tk
        ttk = self.ttk

        # Audit Settings Card
        card_audit = ttk.Frame(self.tab_general, style="Card.TFrame", padding=14)
        card_audit.pack(fill="x", pady=(0, 12))
        card_audit.columnconfigure(1, weight=1)

        ttk.Label(card_audit, text="Audit Settings ([audit])", style="Section.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 10)
        )

        ttk.Label(card_audit, text="Restore Ledger Path:", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        self.var_ledger_path = tk.StringVar()
        ttk.Entry(card_audit, textvariable=self.var_ledger_path).grid(row=1, column=1, sticky="ew", padx=8, pady=4)
        ttk.Button(card_audit, text="Browse...", command=self._on_browse_ledger).grid(row=1, column=2, pady=4)

        ttk.Label(card_audit, text="Default Fail-On Severity:", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=4)
        self.var_fail_on = tk.StringVar()
        ttk.Combobox(
            card_audit,
            textvariable=self.var_fail_on,
            values=("critical", "high", "medium", "low", "info"),
            state="readonly",
            width=18,
        ).grid(row=2, column=1, sticky="w", padx=8, pady=4)

        ttk.Label(card_audit, text="Audit History JSONL:", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=4)
        self.var_history_path = tk.StringVar()
        ttk.Entry(card_audit, textvariable=self.var_history_path).grid(row=3, column=1, sticky="ew", padx=8, pady=4)
        ttk.Button(card_audit, text="Browse...", command=self._on_browse_history).grid(row=3, column=2, pady=4)

        self.var_record_history = tk.BooleanVar()
        ttk.Checkbutton(
            card_audit,
            text="Record audit runs to drift history automatically",
            variable=self.var_record_history,
        ).grid(row=4, column=1, sticky="w", padx=8, pady=4)

        ttk.Label(card_audit, text="AegisInfra Report(s):", style="Card.TLabel").grid(row=5, column=0, sticky="w", pady=4)
        self.var_aegisinfra_reports = tk.StringVar()
        ttk.Entry(card_audit, textvariable=self.var_aegisinfra_reports).grid(row=5, column=1, sticky="ew", padx=8, pady=4)
        ttk.Button(card_audit, text="Browse...", command=self._on_browse_aegisinfra).grid(row=5, column=2, pady=4)

        # Thresholds Card
        card_thresh = ttk.Frame(self.tab_general, style="Card.TFrame", padding=14)
        card_thresh.pack(fill="x", pady=(0, 12))
        card_thresh.columnconfigure(2, weight=1)

        ttk.Label(card_thresh, text="Global RPO & Verification Thresholds ([thresholds])", style="Section.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 10)
        )

        self.var_warn_age = tk.StringVar()
        self.var_high_age = tk.StringVar()
        self.var_crit_age = tk.StringVar()
        self.var_restore_days = tk.StringVar()
        self.var_verify_days = tk.StringVar()

        rows = [
            ("Warning Backup Age (hours):", self.var_warn_age, "Trigger MEDIUM (AV-AGE-002) when latest snapshot is older than this."),
            ("High Backup Age (hours):", self.var_high_age, "Trigger HIGH (AV-AGE-002) when latest snapshot is older than this."),
            ("Critical Backup Age (hours):", self.var_crit_age, "Trigger CRITICAL (AV-AGE-002) when latest snapshot is older than this."),
            ("Max Restore Drill Age (days):", self.var_restore_days, "Trigger HIGH (AV-RST-002) when last verified restore drill is older than this."),
            ("Max Integrity Verify Age (days):", self.var_verify_days, "Max age for restic/borg/PBS integrity checks before flagging AV-RST-001."),
        ]
        for idx, (label, var, hint) in enumerate(rows, start=1):
            ttk.Label(card_thresh, text=label, style="Card.TLabel").grid(row=idx, column=0, sticky="w", pady=4)
            ttk.Entry(card_thresh, textvariable=var, width=14).grid(row=idx, column=1, sticky="w", padx=8, pady=4)
            ttk.Label(card_thresh, text=hint, style="Card.TLabel", foreground="#64748B").grid(
                row=idx, column=2, sticky="w", padx=6, pady=4
            )

        # Action buttons row
        btn_row = ttk.Frame(self.tab_general)
        btn_row.pack(fill="x")
        ttk.Button(btn_row, text="Apply Settings", style="Accent.TButton", command=self._apply_general_tab).pack(side="left", padx=(0, 6))
        ttk.Button(btn_row, text="Reset Threshold Defaults", command=self._reset_threshold_defaults).pack(side="left", padx=6)
        ttk.Button(btn_row, text="Apply & Save Config", command=self._on_save_config).pack(side="left", padx=6)

    def _populate_general_tab(self) -> None:
        self.var_config_path.set(str(self.config_path or ""))
        self.var_ledger_path.set(self.config.ledger_path)
        self.var_history_path.set(self.config.history_path)
        self.var_record_history.set(bool(self.config.record_history))
        self.var_aegisinfra_reports.set(", ".join(self.config.aegisinfra_reports))
        self.var_fail_on.set(self.config.default_fail_on.value)
        t = self.config.thresholds
        self.var_warn_age.set(str(t.warn_age_hours))
        self.var_high_age.set(str(t.high_age_hours))
        self.var_crit_age.set(str(t.critical_age_hours))
        self.var_restore_days.set(str(t.restore_max_age_days))
        self.var_verify_days.set(str(t.verify_max_age_days))

    def _apply_general_tab(self) -> bool:
        try:
            warn_h = float(self.var_warn_age.get().strip())
            high_h = float(self.var_high_age.get().strip())
            crit_h = float(self.var_crit_age.get().strip())
            rst_d = int(float(self.var_restore_days.get().strip()))
            ver_d = int(float(self.var_verify_days.get().strip()))
            fail_on = Severity.from_str(self.var_fail_on.get())
        except ValueError as exc:
            self.messagebox.showerror("Invalid Settings", f"Please check threshold values:\n{exc}")
            return False

        old_defaults = self.config.thresholds
        new_defaults = ThresholdsConfig(
            warn_age_hours=warn_h,
            high_age_hours=high_h,
            critical_age_hours=crit_h,
            restore_max_age_days=rst_d,
            verify_max_age_days=ver_d,
        )
        # Propagate global default changes to targets that did not override them
        for target in self.config.targets:
            for attr in ("warn_age_hours", "high_age_hours", "critical_age_hours", "restore_max_age_days", "verify_max_age_days"):
                if getattr(target.thresholds, attr) == getattr(old_defaults, attr):
                    setattr(target.thresholds, attr, getattr(new_defaults, attr))

        self.config.thresholds = new_defaults
        self.config.default_fail_on = fail_on
        self.config.ledger_path = self.var_ledger_path.get().strip() or ".aegisvault/restore-ledger.json"
        self.config.history_path = self.var_history_path.get().strip() or ".aegisvault/audit-history.jsonl"
        self.config.record_history = bool(self.var_record_history.get())
        self.config.aegisinfra_reports = [
            p.strip() for p in self.var_aegisinfra_reports.get().split(",") if p.strip()
        ]
        self._set_status("Applied general audit settings and thresholds.")
        return True

    def _reset_threshold_defaults(self) -> None:
        d = ThresholdsConfig()
        self.var_warn_age.set(str(d.warn_age_hours))
        self.var_high_age.set(str(d.high_age_hours))
        self.var_crit_age.set(str(d.critical_age_hours))
        self.var_restore_days.set(str(d.restore_max_age_days))
        self.var_verify_days.set(str(d.verify_max_age_days))
        self._set_status("Threshold fields reset to factory defaults (click Apply or Save to commit).")

    # ------------------------------------------------------------------
    # Tab 2: Backup Targets
    # ------------------------------------------------------------------
    def _build_targets_tab(self) -> None:
        tk = self.tk
        ttk = self.ttk

        paned = ttk.Panedwindow(self.tab_targets, orient="horizontal")
        paned.pack(fill="both", expand=True)

        # Left list panel
        left = ttk.Frame(paned, padding=(0, 0, 8, 0))
        paned.add(left, weight=1)

        ttk.Label(left, text="Configured Backup Targets", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 6))

        cols = ("id", "backend", "mode", "criticality")
        self.target_tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse", height=18)
        self.target_tree.heading("id", text="Target ID")
        self.target_tree.heading("backend", text="Backend")
        self.target_tree.heading("mode", text="Mode")
        self.target_tree.heading("criticality", text="Crit")
        self.target_tree.column("id", width=130)
        self.target_tree.column("backend", width=68, anchor="center")
        self.target_tree.column("mode", width=62, anchor="center")
        self.target_tree.column("criticality", width=68, anchor="center")
        self.target_tree.pack(fill="both", expand=True)
        self.target_tree.bind("<<TreeviewSelect>>", self._on_target_selected)

        left_btns = ttk.Frame(left, padding=(0, 8, 0, 0))
        left_btns.pack(fill="x")
        ttk.Button(left_btns, text="+ Add", command=self._on_add_target).pack(side="left", padx=(0, 4))
        ttk.Button(left_btns, text="Duplicate", command=self._on_duplicate_target).pack(side="left", padx=4)
        ttk.Button(left_btns, text="Remove", command=self._on_remove_target).pack(side="left", padx=4)

        # Right scrollable detail editor
        right_outer = ttk.Frame(paned)
        paned.add(right_outer, weight=3)

        canvas = tk.Canvas(right_outer, bg="#FFFFFF", highlightthickness=1, highlightbackground="#CBD5E1")
        vscroll = ttk.Scrollbar(right_outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vscroll.set)
        vscroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        form = ttk.Frame(canvas, style="Card.TFrame", padding=14)
        form_window = canvas.create_window((0, 0), window=form, anchor="nw")

        def _sync_scroll(_event: Any = None) -> None:
            canvas.configure(scrollregion=canvas.bbox("all"))

        def _sync_width(event: Any) -> None:
            canvas.itemconfigure(form_window, width=event.width)

        def _on_mousewheel(event: Any) -> None:
            if event.delta:
                canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        form.bind("<Configure>", _sync_scroll)
        canvas.bind("<Configure>", _sync_width)
        canvas.bind("<Enter>", lambda _e: canvas.bind_all("<MouseWheel>", _on_mousewheel))
        canvas.bind("<Leave>", lambda _e: canvas.unbind_all("<MouseWheel>"))

        form.columnconfigure(1, weight=1)
        form.columnconfigure(3, weight=1)

        # Target form variables
        self.tv_id = tk.StringVar()
        self.tv_name = tk.StringVar()
        self.tv_backend = tk.StringVar()
        self.tv_mode = tk.StringVar()
        self.tv_asset_id = tk.StringVar()
        self.tv_hostname = tk.StringVar()
        self.tv_host_aliases = tk.StringVar()
        self.tv_env = tk.StringVar()
        self.tv_crit = tk.StringVar()

        self.tv_repo = tk.StringVar()
        self.tv_source_paths = tk.StringVar()
        self.tv_source_host = tk.StringVar()
        self.tv_source_device = tk.StringVar()
        self.tv_source_mount = tk.StringVar()
        self.tv_target_host = tk.StringVar()
        self.tv_target_device = tk.StringVar()
        self.tv_target_mount = tk.StringVar()
        self.tv_offsite = tk.StringVar()
        self.tv_enc_rest = tk.StringVar()
        self.tv_bundle = tk.StringVar()

        self.tv_canary = tk.StringVar()
        self.tv_sha256 = tk.StringVar()
        self.tv_expected_content = tk.StringVar()
        self.tv_sample_limit = tk.StringVar()
        self.tv_restore_timeout = tk.StringVar()

        r = 0
        ttk.Label(form, text="Target Identity & AegisInfra Metadata", style="Section.TLabel").grid(
            row=r, column=0, columnspan=4, sticky="w", pady=(0, 8)
        )
        r += 1
        self._grid_entry(form, r, 0, "Target ID:", self.tv_id)
        self._grid_entry(form, r, 2, "Display Name:", self.tv_name)
        r += 1
        self._grid_combo(form, r, 0, "Backend:", self.tv_backend, ("restic", "borg", "pbs", "rsync"))
        self._grid_combo(form, r, 2, "Mode:", self.tv_mode, ("offline", "live"))
        r += 1
        self._grid_entry(form, r, 0, "Asset ID:", self.tv_asset_id)
        self._grid_entry(form, r, 2, "Hostname:", self.tv_hostname)
        r += 1
        ttk.Label(form, text="Host Aliases (comma):", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        ttk.Entry(form, textvariable=self.tv_host_aliases).grid(row=r, column=1, columnspan=3, sticky="ew", padx=6, pady=3)
        r += 1
        self._grid_combo(form, r, 0, "Environment:", self.tv_env, ("production", "staging", "development", "homelab"), readonly=False)
        self._grid_combo(form, r, 2, "Criticality:", self.tv_crit, ("critical", "high", "medium", "low"))

        r += 1
        ttk.Separator(form, orient="horizontal").grid(row=r, column=0, columnspan=4, sticky="ew", pady=10)
        r += 1
        ttk.Label(form, text="Storage, Co-location & Offline Bundle", style="Section.TLabel").grid(
            row=r, column=0, columnspan=4, sticky="w", pady=(0, 8)
        )
        r += 1
        ttk.Label(form, text="Repository URI / Path:", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        ttk.Entry(form, textvariable=self.tv_repo).grid(row=r, column=1, columnspan=3, sticky="ew", padx=6, pady=3)
        r += 1
        ttk.Label(form, text="Source Paths (comma):", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        ttk.Entry(form, textvariable=self.tv_source_paths).grid(row=r, column=1, columnspan=3, sticky="ew", padx=6, pady=3)
        r += 1
        self._grid_entry(form, r, 0, "Source Host:", self.tv_source_host)
        self._grid_entry(form, r, 2, "Target Host:", self.tv_target_host)
        r += 1
        self._grid_entry(form, r, 0, "Source Device/Pool:", self.tv_source_device)
        self._grid_entry(form, r, 2, "Target Device/Pool:", self.tv_target_device)
        r += 1
        self._grid_entry(form, r, 0, "Source Mount:", self.tv_source_mount)
        self._grid_entry(form, r, 2, "Target Mount:", self.tv_target_mount)
        r += 1
        self._grid_combo(form, r, 0, "Off-site Copy:", self.tv_offsite, ("auto", "true", "false"))
        self._grid_combo(form, r, 2, "Encrypted at Rest:", self.tv_enc_rest, ("auto", "true", "false"))
        r += 1
        ttk.Label(form, text="Offline Bundle Dir:", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        bundle_row = ttk.Frame(form, style="Card.TFrame")
        bundle_row.grid(row=r, column=1, columnspan=3, sticky="ew", padx=6, pady=3)
        bundle_row.columnconfigure(0, weight=1)
        ttk.Entry(bundle_row, textvariable=self.tv_bundle).grid(row=0, column=0, sticky="ew", padx=(0, 4))
        ttk.Button(bundle_row, text="Browse...", command=self._on_browse_bundle).grid(row=0, column=1)

        r += 1
        ttk.Separator(form, orient="horizontal").grid(row=r, column=0, columnspan=4, sticky="ew", pady=10)
        r += 1
        ttk.Label(form, text="Restore Drill Verification ([targets.restore])", style="Section.TLabel").grid(
            row=r, column=0, columnspan=4, sticky="w", pady=(0, 8)
        )
        r += 1
        self._grid_entry(form, r, 0, "Canary File Path:", self.tv_canary)
        self._grid_entry(form, r, 2, "Expected Content:", self.tv_expected_content)
        r += 1
        ttk.Label(form, text="Expected SHA-256:", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        ttk.Entry(form, textvariable=self.tv_sha256).grid(row=r, column=1, columnspan=3, sticky="ew", padx=6, pady=3)
        r += 1
        self._grid_entry(form, r, 0, "Sample File Limit:", self.tv_sample_limit)
        self._grid_entry(form, r, 2, "Drill Timeout (s):", self.tv_restore_timeout)

        r += 1
        ttk.Separator(form, orient="horizontal").grid(row=r, column=0, columnspan=4, sticky="ew", pady=10)
        r += 1
        opt_hdr = ttk.Frame(form, style="Card.TFrame")
        opt_hdr.grid(row=r, column=0, columnspan=4, sticky="ew", pady=(0, 4))
        ttk.Label(opt_hdr, text="Backend Options JSON ([targets.options])", style="Section.TLabel").pack(side="left")
        ttk.Button(opt_hdr, text="Insert Backend Template", command=self._on_insert_option_template).pack(side="right")

        r += 1
        self.txt_options = tk.Text(form, height=6, font=("Consolas", 9), wrap="word", relief="solid", borderwidth=1)
        self.txt_options.grid(row=r, column=0, columnspan=4, sticky="ew", pady=(0, 10))

        r += 1
        act_row = ttk.Frame(form, style="Card.TFrame")
        act_row.grid(row=r, column=0, columnspan=4, sticky="w")
        ttk.Button(act_row, text="Apply Target Changes", style="Accent.TButton", command=self._apply_current_target).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(act_row, text="Run Audit on This Target", command=self._on_run_single_target_audit).pack(
            side="left", padx=6
        )

    def _grid_entry(self, parent: Any, row: int, col: int, label: str, var: Any) -> None:
        self.ttk.Label(parent, text=label, style="Card.TLabel").grid(row=row, column=col, sticky="w", pady=3, padx=(0 if col == 0 else 8, 0))
        self.ttk.Entry(parent, textvariable=var).grid(row=row, column=col + 1, sticky="ew", padx=6, pady=3)

    def _grid_combo(
        self, parent: Any, row: int, col: int, label: str, var: Any, values: tuple[str, ...], *, readonly: bool = True
    ) -> None:
        self.ttk.Label(parent, text=label, style="Card.TLabel").grid(row=row, column=col, sticky="w", pady=3, padx=(0 if col == 0 else 8, 0))
        self.ttk.Combobox(
            parent,
            textvariable=var,
            values=values,
            state="readonly" if readonly else "normal",
        ).grid(row=row, column=col + 1, sticky="ew", padx=6, pady=3)

    def _refresh_target_list(self, select_index: int | None = None) -> None:
        self._loading_target_form = True
        try:
            for item in self.target_tree.get_children():
                self.target_tree.delete(item)
            for idx, t in enumerate(self.config.targets):
                self.target_tree.insert("", "end", iid=str(idx), values=(t.id, t.backend.value, t.mode, t.criticality))
            if select_index is not None and 0 <= select_index < len(self.config.targets):
                self.target_tree.selection_set(str(select_index))
                self.target_tree.focus(str(select_index))
                self.selected_target_index = select_index
                self._populate_target_form(self.config.targets[select_index])
            else:
                self.selected_target_index = None
        finally:
            self._loading_target_form = False

    def _populate_target_form(self, target: BackupTargetConfig) -> None:
        self.tv_id.set(target.id)
        self.tv_name.set(target.name)
        self.tv_backend.set(target.backend.value)
        self.tv_mode.set(target.mode)
        self.tv_asset_id.set(target.asset_id)
        self.tv_hostname.set(target.hostname)
        self.tv_host_aliases.set(", ".join(target.host_aliases))
        self.tv_env.set(target.environment)
        self.tv_crit.set(target.criticality)

        self.tv_repo.set(target.repository)
        self.tv_source_paths.set(", ".join(target.source_paths))
        self.tv_source_host.set(target.source_host)
        self.tv_source_device.set(target.source_device)
        self.tv_source_mount.set(target.source_mount)
        self.tv_target_host.set(target.target_host)
        self.tv_target_device.set(target.target_device)
        self.tv_target_mount.set(target.target_mount)
        self.tv_offsite.set(_bool_to_tri(target.offsite_copy))
        self.tv_enc_rest.set(_bool_to_tri(target.encrypted_at_rest))
        self.tv_bundle.set(target.bundle_path)

        self.tv_canary.set(target.restore.canary_path)
        self.tv_sha256.set(target.restore.expected_sha256)
        self.tv_expected_content.set(target.restore.expected_content)
        self.tv_sample_limit.set(str(target.restore.sample_file_limit))
        self.tv_restore_timeout.set(str(target.restore.timeout_seconds))

        self.txt_options.delete("1.0", "end")
        self.txt_options.insert("1.0", json.dumps(target.options, indent=2) if target.options else "{}")

    def _apply_current_target(self, *, silent: bool = False) -> bool:
        if self.selected_target_index is None or not (0 <= self.selected_target_index < len(self.config.targets)):
            return True

        target = self.config.targets[self.selected_target_index]
        new_id = self.tv_id.get().strip()
        if not new_id:
            if not silent:
                self.messagebox.showerror("Validation Error", "Target ID cannot be empty.")
            return False

        for idx, other in enumerate(self.config.targets):
            if idx != self.selected_target_index and other.id == new_id:
                if not silent:
                    self.messagebox.showerror("Validation Error", f"Duplicate Target ID '{new_id}'.")
                return False

        raw_opts = self.txt_options.get("1.0", "end").strip()
        try:
            parsed_opts = json.loads(raw_opts) if raw_opts else {}
            if not isinstance(parsed_opts, dict):
                raise ValueError("Backend options must be a JSON object ({}).")
        except (json.JSONDecodeError, ValueError) as exc:
            if not silent:
                self.messagebox.showerror("Invalid Options JSON", f"Could not parse Backend Options JSON:\n{exc}")
            return False

        try:
            backend = BackendType.from_str(self.tv_backend.get())
            sample_limit = max(1, int(self.tv_sample_limit.get().strip() or "5"))
            timeout_s = max(5, int(self.tv_restore_timeout.get().strip() or "300"))
        except ValueError as exc:
            if not silent:
                self.messagebox.showerror("Validation Error", str(exc))
            return False

        target.id = new_id
        target.name = self.tv_name.get().strip() or new_id
        target.backend = backend
        target.mode = self.tv_mode.get().strip().lower() or "offline"
        target.asset_id = self.tv_asset_id.get().strip() or new_id
        target.hostname = self.tv_hostname.get().strip()
        target.host_aliases = [a.strip() for a in self.tv_host_aliases.get().split(",") if a.strip()]
        target.environment = self.tv_env.get().strip() or "production"
        target.criticality = self.tv_crit.get().strip().lower() or "high"

        target.repository = self.tv_repo.get().strip()
        target.source_paths = [p.strip() for p in self.tv_source_paths.get().split(",") if p.strip()]
        target.source_host = self.tv_source_host.get().strip() or target.hostname
        target.source_device = self.tv_source_device.get().strip()
        target.source_mount = self.tv_source_mount.get().strip()
        target.target_host = self.tv_target_host.get().strip()
        target.target_device = self.tv_target_device.get().strip()
        target.target_mount = self.tv_target_mount.get().strip()
        target.offsite_copy = _tri_to_bool(self.tv_offsite.get())
        target.encrypted_at_rest = _tri_to_bool(self.tv_enc_rest.get())
        target.bundle_path = self.tv_bundle.get().strip()
        target.options = parsed_opts
        target.restore = RestoreConfig(
            canary_path=self.tv_canary.get().strip(),
            expected_sha256=self.tv_sha256.get().strip(),
            expected_content=self.tv_expected_content.get().strip(),
            sample_file_limit=sample_limit,
            timeout_seconds=timeout_s,
        )

        # Update list row text
        iid = str(self.selected_target_index)
        if self.target_tree.exists(iid):
            self.target_tree.item(iid, values=(target.id, target.backend.value, target.mode, target.criticality))
        if not silent:
            self._set_status(f"Applied changes to target '{target.id}'.")
        return True

    def _on_target_selected(self, _event: Any = None) -> None:
        if self._loading_target_form:
            return
        sel = self.target_tree.selection()
        if not sel:
            return
        new_idx = int(sel[0])
        if self.selected_target_index is not None and self.selected_target_index != new_idx:
            self._apply_current_target(silent=True)
        self.selected_target_index = new_idx
        self._populate_target_form(self.config.targets[new_idx])

    def _on_add_target(self) -> None:
        self._apply_current_target(silent=True)
        existing = {t.id for t in self.config.targets}
        n = len(self.config.targets) + 1
        while f"target-{n}" in existing:
            n += 1
        new_target = BackupTargetConfig(
            id=f"target-{n}",
            name=f"Backup Target {n}",
            backend=BackendType.RESTIC,
            mode="offline",
            asset_id=f"asset-{n}",
            hostname="host.internal",
            environment="production",
            criticality="high",
            thresholds=copy.deepcopy(self.config.thresholds),
        )
        self.config.targets.append(new_target)
        self._refresh_target_list(select_index=len(self.config.targets) - 1)
        self._set_status(f"Added target '{new_target.id}'.")

    def _on_duplicate_target(self) -> None:
        if self.selected_target_index is None:
            return
        if not self._apply_current_target():
            return
        src = self.config.targets[self.selected_target_index]
        dup = copy.deepcopy(src)
        existing = {t.id for t in self.config.targets}
        suffix = 2
        while f"{src.id}-{suffix}" in existing:
            suffix += 1
        dup.id = f"{src.id}-{suffix}"
        dup.name = f"{src.name} (Copy)"
        self.config.targets.append(dup)
        self._refresh_target_list(select_index=len(self.config.targets) - 1)
        self._set_status(f"Duplicated target '{src.id}' -> '{dup.id}'.")

    def _on_remove_target(self) -> None:
        if self.selected_target_index is None:
            return
        if len(self.config.targets) <= 1:
            self.messagebox.showinfo("Minimum Target", "Configuration must keep at least one backup target.")
            return
        removed = self.config.targets.pop(self.selected_target_index)
        next_idx = min(self.selected_target_index, len(self.config.targets) - 1)
        self._refresh_target_list(select_index=next_idx)
        self._set_status(f"Removed target '{removed.id}'.")

    def _on_insert_option_template(self) -> None:
        backend = self.tv_backend.get().strip().lower()
        tpl = BACKEND_OPTION_TEMPLATES.get(backend, {})
        self.txt_options.delete("1.0", "end")
        self.txt_options.insert("1.0", json.dumps(tpl, indent=2))
        self._set_status(f"Inserted default options template for '{backend}'.")

    # ------------------------------------------------------------------
    # Tab 3: Audit & Restore Results
    # ------------------------------------------------------------------
    def _build_results_tab(self) -> None:
        tk = self.tk
        ttk = self.ttk

        # Score summary banner
        banner = ttk.Frame(self.tab_results, style="Card.TFrame", padding=12)
        banner.pack(fill="x", pady=(0, 8))

        self.var_score_banner = tk.StringVar(value="No audit executed yet — click 'Run Audit' to evaluate targets.")
        ttk.Label(banner, textvariable=self.var_score_banner, style="Section.TLabel").pack(side="left")

        self.var_sev_filter = tk.StringVar(value="all")
        filter_box = ttk.Frame(banner, style="Card.TFrame")
        filter_box.pack(side="right")
        ttk.Label(filter_box, text="Filter Severity:", style="Card.TLabel").pack(side="left", padx=(0, 4))
        cb = ttk.Combobox(
            filter_box,
            textvariable=self.var_sev_filter,
            values=("all", "critical", "high", "medium", "low"),
            state="readonly",
            width=10,
        )
        cb.pack(side="left")
        cb.bind("<<ComboboxSelected>>", lambda _e: self._populate_findings_table())

        # Target scores table
        t_cols = ("target", "backend", "score", "age", "encrypt", "retention", "restore")
        self.res_target_tree = ttk.Treeview(self.tab_results, columns=t_cols, show="headings", height=5)
        for col, title, width in (
            ("target", "Target", 170),
            ("backend", "Backend", 80),
            ("score", "Score", 90),
            ("age", "Latest Age", 95),
            ("encrypt", "Encryption", 120),
            ("retention", "Retention", 120),
            ("restore", "Restore Drill", 120),
        ):
            self.res_target_tree.heading(col, text=title)
            self.res_target_tree.column(col, width=width, anchor="w" if col == "target" else "center")
        self.res_target_tree.pack(fill="x", pady=(0, 8))

        # Findings + Raw Output sub-notebook
        sub_nb = ttk.Notebook(self.tab_results)
        sub_nb.pack(fill="both", expand=True)

        tab_find = ttk.Frame(sub_nb, padding=6)
        tab_raw = ttk.Frame(sub_nb, padding=6)
        sub_nb.add(tab_find, text="Findings & Remediation")
        sub_nb.add(tab_raw, text="Raw Report Preview")

        f_cols = ("severity", "rule", "target", "backend", "title")
        self.findings_tree = ttk.Treeview(tab_find, columns=f_cols, show="headings", height=9)
        for col, title, width in (
            ("severity", "Severity", 88),
            ("rule", "Rule ID", 95),
            ("target", "Target", 145),
            ("backend", "Backend", 75),
            ("title", "Title", 420),
        ):
            self.findings_tree.heading(col, text=title)
            self.findings_tree.column(col, width=width)
        self.findings_tree.pack(fill="both", expand=True)
        self.findings_tree.bind("<<TreeviewSelect>>", self._on_finding_selected)

        self.txt_finding_detail = tk.Text(tab_find, height=5, font=("Segoe UI", 9), wrap="word", relief="solid", borderwidth=1)
        self.txt_finding_detail.pack(fill="x", pady=(6, 0))
        self.txt_finding_detail.configure(state="disabled")

        raw_bar = ttk.Frame(tab_raw)
        raw_bar.pack(fill="x", pady=(0, 4))
        self.var_raw_fmt = tk.StringVar(value="terminal")
        ttk.Label(raw_bar, text="Format:").pack(side="left", padx=(0, 4))
        raw_cb = ttk.Combobox(
            raw_bar,
            textvariable=self.var_raw_fmt,
            values=("terminal", "json", "markdown", "sarif"),
            state="readonly",
            width=12,
        )
        raw_cb.pack(side="left")
        raw_cb.bind("<<ComboboxSelected>>", lambda _e: self._refresh_raw_preview())

        self.txt_raw = tk.Text(tab_raw, font=("Consolas", 9), wrap="none", relief="solid", borderwidth=1)
        self.txt_raw.pack(fill="both", expand=True)

    # ------------------------------------------------------------------
    # Actions & File Dialogs
    # ------------------------------------------------------------------
    def _commit_all_forms(self) -> bool:
        return self._apply_general_tab() and self._apply_current_target()

    def _on_open_config(self) -> None:
        chosen = self.filedialog.askopenfilename(
            title="Open AegisVault Configuration",
            filetypes=[("TOML files", "*.toml"), ("All files", "*.*")],
        )
        if not chosen:
            return
        try:
            self.config = load_config(chosen)
            self.config_path = Path(chosen).resolve()
            self._populate_general_tab()
            self._refresh_target_list(select_index=0 if self.config.targets else None)
            self._set_status(f"Loaded configuration: {self.config_path}")
        except Exception as exc:
            self.messagebox.showerror("Load Error", f"Failed to load configuration:\n{exc}")

    def _on_new_config(self) -> None:
        self.config = _default_blank_config(Path.cwd())
        self.config_path = Path.cwd() / "aegisvault.toml"
        self._populate_general_tab()
        self._refresh_target_list(select_index=0)
        self._set_status("Initialized a new default configuration (unsaved).")

    def _on_save_config(self) -> None:
        if not self._commit_all_forms():
            return
        raw_path = self.var_config_path.get().strip()
        if not raw_path:
            self._on_save_config_as()
            return
        try:
            saved = save_config(self.config, raw_path)
            self.config_path = saved
            self.var_config_path.set(str(saved))
            self._set_status(f"Saved configuration to {saved}")
        except Exception as exc:
            self.messagebox.showerror("Save Error", f"Could not save configuration:\n{exc}")

    def _on_save_config_as(self) -> None:
        if not self._commit_all_forms():
            return
        chosen = self.filedialog.asksaveasfilename(
            title="Save AegisVault Configuration",
            defaultextension=".toml",
            initialfile="aegisvault.toml",
            filetypes=[("TOML files", "*.toml"), ("All files", "*.*")],
        )
        if not chosen:
            return
        try:
            saved = save_config(self.config, chosen)
            self.config_path = saved
            self.var_config_path.set(str(saved))
            self._set_status(f"Saved configuration to {saved}")
        except Exception as exc:
            self.messagebox.showerror("Save Error", f"Could not save configuration:\n{exc}")

    def _on_browse_ledger(self) -> None:
        chosen = self.filedialog.asksaveasfilename(
            title="Select Restore Ledger File",
            defaultextension=".json",
            initialfile="restore-ledger.json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if chosen:
            self.var_ledger_path.set(chosen)

    def _on_browse_history(self) -> None:
        chosen = self.filedialog.asksaveasfilename(
            title="Select Audit History JSONL File",
            defaultextension=".jsonl",
            initialfile="audit-history.jsonl",
            filetypes=[("JSONL files", "*.jsonl"), ("All files", "*.*")],
        )
        if chosen:
            self.var_history_path.set(chosen)

    def _on_browse_aegisinfra(self) -> None:
        chosen = self.filedialog.askopenfilenames(
            title="Select AegisInfra JSON Report(s)",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if chosen:
            self.var_aegisinfra_reports.set(", ".join(chosen))

    def _on_test_notifications(self) -> None:
        if not self._commit_all_forms():
            return
        if not self.config.notifications:
            self.messagebox.showinfo(
                "No Notification Channels",
                "No [[notifications]] channels are defined in the current TOML configuration.",
            )
            return
        report = self.last_report or run_audit(self.config, compare_history=True, record_history=False)
        results = dispatch_notifications(self.config.notifications, report, dry_run=True, force=True)
        summary = "\n".join(
            f"- {r.channel_id} ({r.channel_type}): {r.message}" for r in results
        )
        self.messagebox.showinfo("Notification Dry-Run Results", summary)
        self._set_status(f"Tested {len(results)} notification channel(s) in dry-run mode.")

    def _on_browse_bundle(self) -> None:
        chosen = self.filedialog.askdirectory(title="Select Offline Bundle Directory")
        if chosen:
            self.tv_bundle.set(chosen)

    def _on_run_audit(self, target_ids: list[str] | None = None) -> None:
        if not self._commit_all_forms():
            return
        try:
            report = run_audit(self.config, target_ids=target_ids)
        except Exception as exc:
            self.messagebox.showerror("Audit Error", str(exc))
            return

        self.last_report = report
        self._render_results(report)
        self.notebook.select(self.tab_results)
        self._set_status(
            f"Audit completed: Score {report.resilience_score}/100 (Grade {report.grade}), "
            f"{len(report.findings)} finding(s)."
        )

    def _on_run_single_target_audit(self) -> None:
        if self.selected_target_index is None:
            return
        if not self._apply_current_target():
            return
        tid = self.config.targets[self.selected_target_index].id
        self._on_run_audit(target_ids=[tid])

    def _on_run_restore_drill(self) -> None:
        if not self._commit_all_forms():
            return
        target: BackupTargetConfig | None = None
        if self.selected_target_index is not None and 0 <= self.selected_target_index < len(self.config.targets):
            target = self.config.targets[self.selected_target_index]
        elif self.config.targets:
            target = self.config.targets[0]
        if target is None:
            return

        ledger = RestoreLedger(self.config.ledger_path)
        rec = run_restore_drill(target, ledger=ledger)
        title = "Restore Drill Passed" if rec.status == "passed" else "Restore Drill Failed"
        msg = (
            f"Target: {rec.target_id} ({rec.backend})\n"
            f"Status: {rec.status.upper()}\n"
            f"Files verified: {rec.files_verified} ({rec.bytes_restored} bytes)\n"
            f"Observed RTO: {rec.rto_seconds:.3f}s\n"
            f"Notes: {rec.notes}\n\n"
            f"Ledger updated: {self.config.ledger_path}"
        )
        if rec.status == "passed":
            self.messagebox.showinfo(title, msg)
        else:
            self.messagebox.showwarning(title, msg)
        self._set_status(f"Restore drill for '{rec.target_id}': {rec.status.upper()} ({rec.rto_seconds:.3f}s).")
        if self.last_report is not None:
            self._on_run_audit()

    def _on_verify_ledger(self) -> None:
        self._apply_general_tab()
        ledger = RestoreLedger(self.config.ledger_path)
        valid, errors = ledger.verify_integrity()
        count = len(ledger.load()) if valid else 0
        if valid:
            self.messagebox.showinfo(
                "Restore Ledger Verified",
                f"SHA-256 hash chain is VALID.\n\nPath: {self.config.ledger_path}\nRecords: {count}",
            )
            self._set_status(f"Restore ledger verified ({count} record(s)).")
        else:
            self.messagebox.showerror(
                "Restore Ledger Integrity Failed",
                f"Ledger verification FAILED:\n\n" + "\n".join(errors),
            )
            self._set_status("Restore ledger integrity check FAILED.")

    def _on_export_report(self) -> None:
        if self.last_report is None:
            self._on_run_audit()
            if self.last_report is None:
                return
        chosen = self.filedialog.asksaveasfilename(
            title="Export Audit Report",
            defaultextension=".html",
            initialfile="aegisvault-report.html",
            filetypes=[
                ("Offline HTML report", "*.html"),
                ("JSON report", "*.json"),
                ("Markdown report", "*.md"),
                ("SARIF 2.1.0 report", "*.sarif"),
                ("Text report", "*.txt"),
            ],
        )
        if not chosen:
            return
        out_path = Path(chosen)
        ext = out_path.suffix.lower()
        if ext in (".html", ".htm"):
            content = render_html(self.last_report)
        elif ext == ".md":
            content = render_markdown(self.last_report)
        elif ext == ".sarif":
            content = render_sarif(self.last_report)
        elif ext == ".txt":
            content = render_terminal(self.last_report, use_color=False)
        else:
            content = render_json(self.last_report)
        out_path.write_text(content, encoding="utf-8")
        self._set_status(f"Exported report to {out_path}")

    def _render_results(self, report: AuditReport) -> None:
        sev = report.severity_counts
        ledger_tag = "Ledger: OK" if report.ledger_valid is not False else "Ledger: TAMPERED"
        extras: list[str] = [ledger_tag]
        if report.drift is not None:
            sign = "+" if report.drift.score_delta >= 0 else ""
            extras.append(f"Drift: {sign}{report.drift.score_delta}")
        if report.correlation is not None:
            extras.append(f"Compound: {len(report.correlation.compound_risks)}")
        self.var_score_banner.set(
            f"Resilience Score: {report.resilience_score}/100 (Grade {report.grade})   |   "
            f"CRIT={sev.get('critical', 0)}  HIGH={sev.get('high', 0)}  "
            f"MED={sev.get('medium', 0)}  LOW={sev.get('low', 0)}   |   "
            + " | ".join(extras)
        )

        for item in self.res_target_tree.get_children():
            self.res_target_tree.delete(item)
        for t in report.targets:
            s = t.summary
            age_h = s.get("latest_snapshot_age_hours")
            age_str = "none" if age_h is None else (f"{float(age_h)/24.0:.1f}d" if float(age_h) >= 48 else f"{float(age_h):.1f}h")
            ret_str = "MIRROR-DEL" if s.get("destructive_mirror") else ("ok" if s.get("retention_configured") else "none")
            self.res_target_tree.insert(
                "",
                "end",
                values=(
                    t.target_id,
                    t.backend,
                    f"{t.resilience_score} ({t.grade})",
                    age_str,
                    s.get("encryption_status", "unknown"),
                    ret_str,
                    s.get("last_restore_drill_status", "never_tested"),
                ),
            )

        self._populate_findings_table()
        self._refresh_raw_preview()

    def _populate_findings_table(self) -> None:
        for item in self.findings_tree.get_children():
            self.findings_tree.delete(item)
        if self.last_report is None:
            return
        flt = self.var_sev_filter.get().lower()
        for idx, f in enumerate(self.last_report.findings):
            if flt != "all" and f.severity.value != flt:
                continue
            self.findings_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(f.severity.value.upper(), f.rule_id, f.target_id, f.backend, f.title),
            )
        self._show_finding_detail(None)

    def _on_finding_selected(self, _event: Any = None) -> None:
        sel = self.findings_tree.selection()
        if not sel or self.last_report is None:
            return
        idx = int(sel[0])
        if 0 <= idx < len(self.last_report.findings):
            self._show_finding_detail(self.last_report.findings[idx])

    def _show_finding_detail(self, finding: Any) -> None:
        self.txt_finding_detail.configure(state="normal")
        self.txt_finding_detail.delete("1.0", "end")
        if finding is None:
            self.txt_finding_detail.insert("1.0", "Select a finding above to inspect full details and remediation.")
        else:
            self.txt_finding_detail.insert(
                "1.0",
                f"[{finding.severity.value.upper()}] {finding.rule_id} — {finding.title}\n"
                f"Target: {finding.target_id} ({finding.target_name}, {finding.backend}) | "
                f"Asset: {finding.asset_id} | Host: {finding.hostname}\n"
                f"Detail: {finding.message}\n"
                f"Remediation: {finding.remediation}",
            )
        self.txt_finding_detail.configure(state="disabled")

    def _refresh_raw_preview(self) -> None:
        self.txt_raw.delete("1.0", "end")
        if self.last_report is None:
            return
        fmt = self.var_raw_fmt.get()
        if fmt == "json":
            txt = render_json(self.last_report)
        elif fmt == "markdown":
            txt = render_markdown(self.last_report)
        elif fmt == "sarif":
            txt = render_sarif(self.last_report)
        else:
            txt = render_terminal(self.last_report, use_color=False)
        self.txt_raw.insert("1.0", txt)

    def _set_status(self, message: str) -> None:
        self.var_status.set(message)
