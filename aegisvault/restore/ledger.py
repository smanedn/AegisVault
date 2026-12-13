"""Tamper-evident hash-chained ledger for restore drill attestations."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from ..models import RestoreDrillRecord

GENESIS_HASH = "GENESIS"


def compute_record_hash(record: RestoreDrillRecord) -> str:
    """Compute deterministic SHA-256 hash over a RestoreDrillRecord payload."""
    canonical = json.dumps(record.payload_for_hash(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class RestoreLedger:
    """Append-only JSON ledger linking restore drill records in a SHA-256 hash chain."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def exists(self) -> bool:
        return self.path.is_file()

    def load(self) -> list[RestoreDrillRecord]:
        if not self.path.is_file():
            return []
        with self.path.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        entries = raw.get("records", []) if isinstance(raw, dict) else []
        return [RestoreDrillRecord.from_dict(entry) for entry in entries if isinstance(entry, dict)]

    def verify_integrity(self) -> tuple[bool, list[str]]:
        """Verify that every record matches its SHA-256 hash and links cleanly to the prior record."""
        if not self.path.is_file():
            return True, []
        try:
            records = self.load()
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
            return False, [f"Failed to load restore ledger '{self.path}': {exc}"]

        errors: list[str] = []
        expected_prev = GENESIS_HASH
        for idx, rec in enumerate(records):
            if rec.prev_hash != expected_prev:
                errors.append(
                    f"Record #{idx} ({rec.record_id}) prev_hash mismatch: "
                    f"expected '{expected_prev}', got '{rec.prev_hash}'."
                )
            computed = compute_record_hash(rec)
            if rec.record_hash != computed:
                errors.append(
                    f"Record #{idx} ({rec.record_id}) hash mismatch: "
                    f"expected '{computed}', got '{rec.record_hash}'."
                )
            expected_prev = rec.record_hash

        return len(errors) == 0, errors

    def append(self, record: RestoreDrillRecord) -> RestoreDrillRecord:
        """Append a new record to the hash chain and persist atomically."""
        records = self.load()
        record.prev_hash = records[-1].record_hash if records else GENESIS_HASH
        record.record_hash = compute_record_hash(record)
        records.append(record)

        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": "1.0",
            "records": [r.to_dict() for r in records],
        }
        tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
        with tmp_path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        os.replace(tmp_path, self.path)
        return record

    def get_records_for_target(self, target_id: str) -> list[RestoreDrillRecord]:
        return [r for r in self.load() if r.target_id == target_id]
