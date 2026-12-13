"""Canonical JSON reporter designed for automation and AegisInfra correlation."""

from __future__ import annotations

import json

from ..models import AuditReport


def render_json(report: AuditReport, *, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent) + "\n"
