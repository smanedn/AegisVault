"""Persistent JSONL audit history store and drift calculation."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

from .models import AuditDrift, AuditReport, Severity, isoformat_utc


def _finding_fingerprint(target_id: str, rule_id: str) -> tuple[str, str]:
    return (target_id, rule_id)


def serialize_report_snapshot(report: AuditReport) -> dict[str, Any]:
    """Convert an AuditReport into a compact JSON-serializable history entry."""
    fingerprints = [
        {
            "target_id": f.target_id,
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "title": f.title,
        }
        for f in report.findings
    ]
    if report.correlation:
        for cr in report.correlation.compound_risks:
            fingerprints.append(
                {
                    "target_id": cr.target_id,
                    "rule_id": cr.risk_id,
                    "severity": cr.risk_level.value,
                    "title": cr.title,
                }
            )

    return {
        "run_id": f"run-{uuid.uuid4().hex[:12]}",
        "generated_at": isoformat_utc(report.generated_at) or "",
        "resilience_score": int(report.resilience_score),
        "grade": str(report.grade),
        "targets_audited": int(report.targets_audited),
        "severity_counts": dict(report.severity_counts),
        "target_scores": {t.target_id: int(t.resilience_score) for t in report.targets},
        "finding_fingerprints": fingerprints,
    }


class AuditHistoryStore:
    """Append-only JSONL history store with bounded retention and atomic writes."""

    def __init__(self, path: str | Path, max_entries: int = 200) -> None:
        self.path = Path(path)
        self.max_entries = max(1, int(max_entries))

    def exists(self) -> bool:
        return self.path.is_file()

    def load_entries(self, limit: int | None = None) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                    if isinstance(obj, dict):
                        entries.append(obj)
                except json.JSONDecodeError:
                    continue
        if limit is not None and limit > 0:
            return entries[-limit:]
        return entries

    def latest_entry(self) -> dict[str, Any] | None:
        entries = self.load_entries(limit=1)
        return entries[-1] if entries else None

    def append(self, report: AuditReport) -> dict[str, Any]:
        """Append a report snapshot atomically, trimming oldest entries past max_entries."""
        entry = serialize_report_snapshot(report)
        entries = self.load_entries()
        entries.append(entry)
        if len(entries) > self.max_entries:
            entries = entries[-self.max_entries :]

        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
        with tmp_path.open("w", encoding="utf-8") as fh:
            for item in entries:
                fh.write(json.dumps(item, separators=(",", ":")) + "\n")
        os.replace(tmp_path, self.path)
        return entry


def compute_drift(report: AuditReport, previous: dict[str, Any] | None) -> AuditDrift | None:
    """Compare current AuditReport against a prior history entry."""
    if not previous:
        return None

    prev_score = int(previous.get("resilience_score", report.resilience_score))
    score_delta = int(report.resilience_score) - prev_score
    prev_grade = str(previous.get("grade", ""))
    prev_run_at = str(previous.get("generated_at", ""))

    prev_target_scores = {
        str(k): int(v)
        for k, v in (previous.get("target_scores") or {}).items()
    }
    target_deltas: dict[str, int] = {}
    for t in report.targets:
        if t.target_id in prev_target_scores:
            target_deltas[t.target_id] = int(t.resilience_score) - prev_target_scores[t.target_id]

    prev_map: dict[tuple[str, str], dict[str, Any]] = {}
    for fp in previous.get("finding_fingerprints") or []:
        if isinstance(fp, dict):
            key = _finding_fingerprint(str(fp.get("target_id", "")), str(fp.get("rule_id", "")))
            prev_map[key] = fp

    curr_snapshot = serialize_report_snapshot(report)
    curr_map: dict[tuple[str, str], dict[str, Any]] = {}
    for fp in curr_snapshot["finding_fingerprints"]:
        key = _finding_fingerprint(str(fp["target_id"]), str(fp["rule_id"]))
        curr_map[key] = fp

    new_findings: list[dict[str, Any]] = []
    resolved_findings: list[dict[str, Any]] = []
    worsened_findings: list[dict[str, Any]] = []

    for key, fp in curr_map.items():
        if key not in prev_map:
            new_findings.append(fp)
        else:
            prev_sev = Severity.from_str(str(prev_map[key].get("severity", "info")))
            curr_sev = Severity.from_str(str(fp.get("severity", "info")))
            if curr_sev.rank > prev_sev.rank:
                worsened_findings.append(
                    {
                        "target_id": fp["target_id"],
                        "rule_id": fp["rule_id"],
                        "title": fp["title"],
                        "previous_severity": prev_sev.value,
                        "current_severity": curr_sev.value,
                    }
                )

    for key, fp in prev_map.items():
        if key not in curr_map:
            resolved_findings.append(fp)

    has_severe_new = any(
        Severity.from_str(str(f.get("severity", "info"))).rank >= Severity.HIGH.rank
        for f in new_findings
    )
    regressed = score_delta < 0 or has_severe_new or len(worsened_findings) > 0

    return AuditDrift(
        previous_run_at=prev_run_at,
        previous_score=prev_score,
        score_delta=score_delta,
        previous_grade=prev_grade,
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        worsened_findings=worsened_findings,
        target_deltas=target_deltas,
        regressed=regressed,
    )
