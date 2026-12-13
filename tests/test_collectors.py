"""Unit and integration tests for restic, borg, PBS, and rsync collectors."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aegisvault.collectors import collect_target
from aegisvault.collectors.base import extract_disk_base, parse_repository_location
from aegisvault.collectors.pbs import parse_proxmox_cfg
from aegisvault.models import BackendType, BackupTargetConfig, EncryptionStatus

FIXTURES = Path(__file__).parent / "fixtures"


class TestHelpers(unittest.TestCase):
    def test_extract_disk_base(self) -> None:
        self.assertEqual(extract_disk_base("/dev/sda1"), "/dev/sda")
        self.assertEqual(extract_disk_base("/dev/sda2"), "/dev/sda")
        self.assertEqual(extract_disk_base("/dev/nvme0n1p1"), "/dev/nvme0n1")
        self.assertEqual(extract_disk_base("/dev/nvme0n1p2"), "/dev/nvme0n1")
        self.assertEqual(extract_disk_base("rpool/ROOT/pve-1"), "rpool")
        self.assertEqual(extract_disk_base(r"C:\Users\data"), "c:")

    def test_parse_repository_location(self) -> None:
        self.assertEqual(
            parse_repository_location("s3:s3.eu-central-1.amazonaws.com/bucket")[:3],
            ("s3", "s3.eu-central-1.amazonaws.com", True),
        )
        self.assertEqual(
            parse_repository_location("rsync://backup.lan/module")[:3],
            ("rsync-daemon", "backup.lan", False),
        )
        self.assertEqual(
            parse_repository_location("backup.lan::module")[:3],
            ("rsync-daemon", "backup.lan", False),
        )
        self.assertEqual(
            parse_repository_location("borg@nas.lan:/volume1/repo")[:3],
            ("ssh", "nas.lan", True),
        )
        self.assertEqual(
            parse_repository_location("rest:http://restic.lan:8000/repo")[:3],
            ("rest-http", "restic.lan", False),
        )
        self.assertEqual(
            parse_repository_location(r"D:\Backups\repo")[:3],
            ("local", "localhost", None),
        )


class TestResticCollector(unittest.TestCase):
    def test_offline_healthy_bundle(self) -> None:
        target = BackupTargetConfig(
            id="app-restic",
            name="App Restic",
            backend=BackendType.RESTIC,
            mode="offline",
            source_host="app-01.internal",
            repository="s3:s3.eu-central-1.amazonaws.com/org/app",
            bundle_path=str(FIXTURES / "restic_healthy"),
        )
        ev = collect_target(target)
        self.assertEqual(ev.collection_errors, [])
        self.assertEqual(ev.encryption_status, EncryptionStatus.ENCRYPTED)
        self.assertEqual(ev.latest_snapshot_id, "a1b2c3d4")
        self.assertTrue(ev.retention.configured)
        self.assertEqual(ev.retention.keep_daily, 7)
        self.assertEqual(ev.retention.keep_weekly, 4)
        self.assertEqual(ev.retention.keep_monthly, 6)
        self.assertFalse(ev.same_host)
        self.assertTrue(ev.offsite_present)


class TestBorgCollector(unittest.TestCase):
    def test_offline_unencrypted_same_disk_and_hardcoded_secret(self) -> None:
        target = BackupTargetConfig(
            id="db-borg",
            name="DB Borg",
            backend=BackendType.BORG,
            mode="offline",
            source_host="db-01.internal",
            source_device="/dev/sda1",
            repository="/var/backups/borg-local",
            target_host="db-01.internal",
            target_device="/dev/sda2",
            bundle_path=str(FIXTURES / "borg_unencrypted"),
        )
        ev = collect_target(target)
        self.assertEqual(ev.encryption_status, EncryptionStatus.UNENCRYPTED)
        self.assertEqual(ev.encryption_mode, "none")
        self.assertTrue(ev.same_host)
        self.assertTrue(ev.same_disk)
        self.assertFalse(ev.retention.configured)
        self.assertTrue(any("BORG_PASSPHRASE" in i for i in ev.credential_issues))

    def test_borg_authenticated_only_and_keyfile_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            (bundle / "info.json").write_text(
                json.dumps({"encryption": {"mode": "authenticated-blake2"}}), encoding="utf-8"
            )
            (bundle / "list.json").write_text(json.dumps({"archives": []}), encoding="utf-8")
            target = BackupTargetConfig(
                id="b1",
                name="B1",
                backend=BackendType.BORG,
                mode="offline",
                bundle_path=str(bundle),
            )
            ev = collect_target(target)
            self.assertEqual(ev.encryption_status, EncryptionStatus.AUTHENTICATED_ONLY)

            # Switch to keyfile-blake2 without keyfile_backed_up
            (bundle / "info.json").write_text(
                json.dumps({"encryption": {"mode": "keyfile-blake2"}}), encoding="utf-8"
            )
            ev2 = collect_target(target)
            self.assertEqual(ev2.encryption_status, EncryptionStatus.ENCRYPTED)
            self.assertTrue(any("keyfile" in i.lower() for i in ev2.credential_issues))


class TestPBSCollector(unittest.TestCase):
    def test_parse_proxmox_cfg(self) -> None:
        sections = parse_proxmox_cfg((FIXTURES / "pbs_mixed" / "prune.cfg").read_text(encoding="utf-8"))
        self.assertEqual(len(sections), 1)
        self.assertEqual(sections[0]["_type"], "prune")
        self.assertEqual(sections[0]["keep-daily"], "7")

    def test_offline_pbs_bundle(self) -> None:
        target = BackupTargetConfig(
            id="pve-pbs",
            name="PVE PBS",
            backend=BackendType.PBS,
            mode="offline",
            source_host="pve-01.internal",
            target_host="pbs-01.internal",
            repository="pbs-01.internal:8007/prod-datastore",
            bundle_path=str(FIXTURES / "pbs_mixed"),
            options={"pbs_datastore": "prod-datastore"},
        )
        ev = collect_target(target)
        self.assertEqual(ev.collection_errors, [])
        self.assertEqual(ev.encryption_status, EncryptionStatus.UNENCRYPTED)
        self.assertTrue(ev.retention.configured)
        self.assertEqual(ev.retention.keep_daily, 7)
        self.assertEqual(ev.last_integrity_check_status, "ok")
        self.assertFalse(ev.offsite_present)
        self.assertFalse(ev.same_host)

    def test_live_pbs_https_api_with_mocked_urlopen(self) -> None:
        received_requests: list[tuple[str, str]] = []
        routes = {
            "/api2/json/admin/datastore/prod/snapshots": {
                "data": [
                    {
                        "backup-type": "vm",
                        "backup-id": "200",
                        "backup-time": 1797156000,
                        "crypt-mode": "encrypt",
                        "verification": {"state": "ok", "time": 1797159600},
                    }
                ]
            },
            "/api2/json/config/prune": {
                "data": [{"id": "p1", "store": "prod", "keep-daily": 7, "keep-weekly": 4}]
            },
            "/api2/json/config/verify": {"data": [{"id": "v1", "store": "prod"}]},
            "/api2/json/config/sync": {"data": [{"id": "s1", "store": "prod"}]},
            "/api2/json/nodes/localhost/tasks?limit=100": {
                "data": [
                    {
                        "upid": "UPID:pbs:001",
                        "worker_type": "restore",
                        "worker_id": "prod:vm/200",
                        "starttime": 1797160000,
                        "endtime": 1797160045,
                        "status": "OK",
                    }
                ]
            },
        }

        class _FakeResponse:
            def __init__(self, payload: dict[str, object]) -> None:
                self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

            def read(self) -> bytes:
                return self._buf.read()

            def __enter__(self) -> "_FakeResponse":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def _fake_urlopen(req, timeout=20, context=None):  # type: ignore[no-untyped-def]
            auth = req.get_header("Authorization", "")
            received_requests.append((req.full_url, auth))
            path = req.full_url.split("pbs-01.internal:8007", 1)[-1]
            return _FakeResponse(routes.get(path, {"data": []}))

        os.environ["TEST_PBS_SECRET"] = "mock-secret-value"
        try:
            target = BackupTargetConfig(
                id="pbs-live",
                name="PBS Live Mock",
                backend=BackendType.PBS,
                mode="live",
                source_host="pve-01.internal",
                target_host="pbs-01.internal",
                options={
                    "pbs_url": "https://pbs-01.internal:8007",
                    "pbs_datastore": "prod",
                    "pbs_token_id": "audit@pbs!tok",
                    "pbs_token_secret_env": "TEST_PBS_SECRET",
                },
            )
            with mock.patch("aegisvault.collectors.pbs.urllib.request.urlopen", side_effect=_fake_urlopen):
                ev = collect_target(target)
        finally:
            os.environ.pop("TEST_PBS_SECRET", None)

        self.assertEqual(ev.collection_errors, [])
        self.assertEqual(ev.encryption_status, EncryptionStatus.ENCRYPTED)
        self.assertTrue(ev.transport_encrypted)
        self.assertTrue(ev.retention.configured)
        self.assertTrue(ev.offsite_present)
        self.assertEqual(len(ev.restore_records), 1)
        self.assertEqual(ev.restore_records[0].status, "passed")
        self.assertEqual(ev.restore_records[0].rto_seconds, 45.0)
        self.assertEqual(len(received_requests), 5)
        self.assertTrue(all(auth == "PBSAPIToken=audit@pbs!tok:mock-secret-value" for _, auth in received_requests))


class TestRsyncCollector(unittest.TestCase):
    def test_offline_destructive_mirror_and_plaintext_daemon(self) -> None:
        target = BackupTargetConfig(
            id="shares-rsync",
            name="Shares Rsync",
            backend=BackendType.RSYNC,
            mode="offline",
            source_host="files-01.internal",
            repository="rsync://backup-nas.internal/shares",
            bundle_path=str(FIXTURES / "rsync_mirror_bad"),
        )
        ev = collect_target(target)
        self.assertEqual(ev.encryption_status, EncryptionStatus.UNENCRYPTED)
        self.assertFalse(ev.transport_encrypted)
        self.assertEqual(ev.transport_protocol, "rsync-daemon")
        self.assertTrue(ev.retention.destructive_mirror)
        self.assertFalse(ev.retention.configured)
        self.assertEqual(ev.last_job_status, "failed")
        self.assertIsNotNone(ev.latest_snapshot_at)

    def test_encrypted_ssh_link_dest_rsync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            (bundle / "jobs").mkdir()
            (bundle / "jobs" / "backup.sh").write_text(
                "rsync -a -e ssh --link-dest=/mnt/vault/prev /srv/data/ backup@remote.lan:/mnt/vault/cur\n",
                encoding="utf-8",
            )
            (bundle / "metadata.json").write_text(
                json.dumps(
                    {
                        "last_backup_at": "2026-12-13T12:00:00Z",
                        "encrypted_at_rest": True,
                        "encryption_layer": "LUKS2",
                        "keep_daily": 7,
                        "keep_weekly": 4,
                        "offsite_present": True,
                    }
                ),
                encoding="utf-8",
            )
            target = BackupTargetConfig(
                id="rsync-good",
                name="Rsync Good",
                backend=BackendType.RSYNC,
                mode="offline",
                source_host="app-01.internal",
                bundle_path=str(bundle),
            )
            ev = collect_target(target)
            self.assertEqual(ev.encryption_status, EncryptionStatus.ENCRYPTED)
            self.assertTrue(ev.transport_encrypted)
            self.assertTrue(ev.retention.configured)
            self.assertFalse(ev.retention.destructive_mirror)
            self.assertEqual(ev.retention.keep_daily, 7)


if __name__ == "__main__":
    unittest.main()
