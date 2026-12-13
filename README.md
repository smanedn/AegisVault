<p align="center">
  <img src="assets/logo.svg" alt="AegisVault Logo" width="420" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Dependencies-Zero%20Stdlib-0f172a?style=for-the-badge" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Audits-Restic%20%7C%20Borg%20%7C%20PBS%20%7C%20Rsync-2563eb?style=for-the-badge" alt="Audits" />
  <img src="https://img.shields.io/badge/Reports-HTML%20%7C%20JSON%20%7C%20Markdown%20%7C%20SARIF-0ea5e9?style=for-the-badge" alt="Reports" />
</p>

**AegisVault** is a zero-dependency Backup Resilience Auditor for `restic`, `borg`, Proxmox Backup Server (PBS), and `rsync`.

> Complementing **AegisInfra**: while AegisInfra audits infrastructure **exposure**, AegisVault audits data **resilience** and **recoverability**.

AegisVault is built in **100% Python Standard Library (Python 3.11+)** with **zero external dependencies**. It runs out of the box on Linux, macOS, and Windows with no `pip install` required.

---

## What It Checks

| Category | Rule IDs | What AegisVault Detects |
| :--- | :--- | :--- |
| **Freshness / RPO** | `AV-AGE-001` – `AV-AGE-003` | Missing snapshots, backups exceeding warn/high/critical RPO age thresholds, and failed recent backup jobs. |
| **Encryption & Secrets** | `AV-ENC-001` – `AV-ENC-003` | Unencrypted repositories (Borg `mode=none` or `authenticated*`, PBS `crypt-mode=none`/`sign-only`, plaintext `rsync` targets), unencrypted transport (`rsync://`, HTTP), hardcoded passphrases in cron/scripts, overly permissive password files, unbacked Borg keyfiles, and disabled PBS TLS verification. |
| **Isolation & 3-2-1** | `AV-LOC-001` – `AV-LOC-003` | Backups stored on the **same disk/partition/pool** as source data (e.g. `/dev/sda1` → `/dev/sda2`, `rpool/ROOT` → `rpool/backup`, same Windows drive), backups on the **same host**, and missing off-site copies/PBS sync jobs. |
| **Retention** | `AV-RET-001` – `AV-RET-003` | Destructive mirrors (`rsync --delete` with no versioning/snapshots), missing `forget`/`prune`/retention schedules, and dangerously thin retention windows. |
| **Restore Verification** | `AV-RST-001` – `AV-RST-004` | **Untested restores**, stale restore drills, integrity-check-only setups (e.g. `restic check` / PBS verify without ever testing file recovery), and failed restore drills. |
| **Compound Risk (AegisInfra)** | `AV-CMP-001` – `AV-CMP-004` | Cross-references **AegisInfra** exposure reports with backup posture to flag exposed hosts that lack isolated, encrypted, or restore-verified backups, plus exposed hosts with zero backup coverage. |
| **Collection Health** | `AV-COL-001` | Broken credentials, unreachable APIs, or missing evidence bundles so blind spots never silently score `100/A`. |

---

## Supported Backends & Dual-Mode Collection

Every backend supports both **live** probing (CLI/SSH/HTTPS API) and **offline/bundle** auditing (exported JSON, config files, cron/systemd units, logs — ideal for CI pipelines, air-gapped environments, and cross-platform testing):

- **`restic`**: Parses `restic snapshots --json`, retention schedules (`forget`/`--prune`), `restic check` logs, and script credential hygiene.
- **`borg` (BorgBackup)**: Parses `borg info --json`, `borg list --json`, raw Borg repository `config` INI files, encryption modes (`none`, `authenticated*`, `repokey*`, `keyfile*`), and `borg prune` / `borgmatic` schedules.
- **`pbs` (Proxmox Backup Server)**: Queries the PBS REST API over HTTPS via Python's stdlib `urllib`/`ssl` (`PBSAPIToken` auth) or parses offline Proxmox `.cfg` files (`datastore.cfg`, `prune.cfg`, `verification.cfg`, `sync.cfg`) plus snapshot/task JSON exports.
- **`rsync`**: Inspects cron jobs, systemd units, shell scripts, `rsnapshot.conf`, and logs to detect plaintext `rsync://` transport, unencrypted destinations, destructive `--delete` mirrors vs `--link-dest`/`--backup-dir`/filesystem snapshots, and job failures.

---

## Verifying That Restores Actually Work

Almost nobody tests their restores until an incident happens. AegisVault ships with a **safe, non-destructive restore drill runner** and a **SHA-256 hash-chained Restore Ledger**:

1. **Automated Sandbox Drill (`verify-restore`)**: Restores a configured canary file (or bounded sample) into an isolated `tempfile.TemporaryDirectory`, validates non-empty readability and optional SHA-256 hash / canary content match, measures **observed RTO**, cleans up the sandbox, and appends a tamper-evident attestation to the Restore Ledger.
2. **Manual Drill Attestation (`ledger --record-manual`)**: Lets operators record full bare-metal / VM restore drills (e.g. quarterly Proxmox VM boot tests) with measured RTO and notes into the same hash-chained ledger.
3. **Integrity Verification (`ledger --verify`)**: Validates the SHA-256 chain across every record to detect accidental or unauthorized tampering.

---

## Quick Start

Requires **Python 3.11+** (tested on Python 3.12) and **zero packages**.

### Configuration & Settings UI + One-Command Runner

Launching the runner script **with no arguments** opens the built-in **AegisVault Configuration & Settings UI** (`tkinter` / `ttk`, with an automatic interactive terminal fallback on headless Linux servers). From the UI you can edit audit settings, RPO/restore thresholds, add or modify backup targets (`restic`, `borg`, `pbs`, `rsync`), save `aegisvault.toml`, run live/offline audits, execute sandbox restore drills, verify the SHA-256 ledger, and export reports.

If `aegisvault.toml` exists in the repository root, it is loaded automatically; otherwise the bundled multi-backend demo configuration (`tests/fixtures/sample_aegisvault.toml`) is loaded so you can try everything immediately.

```bash
# Cross-platform (Windows, Linux, macOS)
python run.py                                  # Launch Configuration & Settings UI
python run.py audit --format markdown          # Run CLI audit directly
python run.py verify-restore --target app-restic
python run.py init-config
```

```powershell
# Windows CMD / PowerShell (no ExecutionPolicy changes needed)
.\run.bat                                      # Launch Configuration & Settings UI
.\run.bat audit --format markdown              # Run CLI audit directly
.\run.bat verify-restore --target app-restic
.\run.bat init-config
```

```bash
# Linux / macOS shell wrapper
./run.sh                                       # Launch Configuration & Settings UI
./run.sh audit --format markdown
./run.sh verify-restore --target app-restic
./run.sh init-config
```

### Direct Python CLI

```bash
# 1. Generate a starter configuration
python -m aegisvault init-config --output aegisvault.toml

# 2. List all built-in audit rules
python -m aegisvault rules

# 3. Run the bundled multi-backend demo audit (offline fixtures)
python -m aegisvault audit --config tests/fixtures/sample_aegisvault.toml

# 4. Export machine-readable and standalone offline HTML reports
python -m aegisvault audit --config tests/fixtures/sample_aegisvault.toml --format html --output report.html
python -m aegisvault audit --config tests/fixtures/sample_aegisvault.toml --format json --output report.json
python -m aegisvault audit --config tests/fixtures/sample_aegisvault.toml --format markdown --output report.md
python -m aegisvault audit --config tests/fixtures/sample_aegisvault.toml --format sarif --output report.sarif

# 5. Execute a safe sandbox restore drill and verify the ledger
python -m aegisvault verify-restore --config tests/fixtures/sample_aegisvault.toml --target app-restic
python -m aegisvault ledger --config tests/fixtures/sample_aegisvault.toml --verify

# 6. Run environment, config, asset, and ledger health check
python healthcheck.py
python -m aegisvault healthcheck --config tests/fixtures/sample_aegisvault.toml

# 7. Correlate exposure with AegisInfra + record drift history + test notifications
python -m aegisvault audit --config tests/fixtures/sample_aegisvault.toml --aegisinfra-report tests/fixtures/aegisinfra_sample.json --record-history --notify-dry-run --fail-on none
python -m aegisvault history --config tests/fixtures/sample_aegisvault.toml
python -m aegisvault notify-test --config tests/fixtures/sample_aegisvault.toml --dry-run
```

### Exit Codes

- `0`: Audit passed (no findings at or above `--fail-on`, or all restore drills passed).
- `1`: Configuration or runtime error.
- `2`: Findings detected at or above `--fail-on` (default: `high`), ledger integrity failure, or failed restore drill.

---

## AegisInfra Integration, Drift History & Notifications

- **Exposure × Resilience Correlation:** Pass `--aegisinfra-report <report.json>` (or configure `aegisinfra_reports` in `aegisvault.toml`) to cross-reference `smanedn/AegisInfra` exposure findings against backup targets via hostname, `source_host`, `asset_id`, and `host_aliases`. Compound risks (`AV-CMP-001`–`AV-CMP-004`) and exposed hosts without backup coverage appear across Terminal, JSON, Markdown, SARIF, and offline HTML reports.
- **Persistent Drift History:** Enable `record_history = true` or pass `--record-history` to store compact audit snapshots in `.aegisvault/audit-history.jsonl`, compute score deltas and new/resolved/escalated findings, and gate CI pipelines with `--fail-on-regression`.
- **Zero-Dependency Notifications:** Configure `[[notifications]]` in `aegisvault.toml` for **Discord**, **Slack**, **ntfy**, **Gotify**, **Telegram**, **Webhook** (with optional HMAC-SHA256 `X-AegisVault-Signature`), or **SMTP** (with HTML + plaintext email) using environment-variable secrets (`url_env`, `token_env`, `password_env`) and trigger policies (`always`, `failure`, `regression`, `resolved`).

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT — see [LICENSE](LICENSE).
