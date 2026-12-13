"""Collector registry for AegisVault backends."""

from __future__ import annotations

from ..models import BackendType, BackupEvidence, BackupTargetConfig
from .base import BaseCollector
from .borg import BorgCollector
from .pbs import PBSCollector
from .restic import ResticCollector
from .rsync import RsyncCollector

COLLECTOR_REGISTRY: dict[BackendType, type[BaseCollector]] = {
    BackendType.RESTIC: ResticCollector,
    BackendType.BORG: BorgCollector,
    BackendType.PBS: PBSCollector,
    BackendType.RSYNC: RsyncCollector,
}


def get_collector(backend: BackendType) -> BaseCollector:
    collector_cls = COLLECTOR_REGISTRY.get(backend)
    if collector_cls is None:
        raise ValueError(f"No collector registered for backend '{backend.value}'.")
    return collector_cls()


def collect_target(target: BackupTargetConfig) -> BackupEvidence:
    return get_collector(target.backend).collect(target)


__all__ = [
    "BaseCollector",
    "BorgCollector",
    "COLLECTOR_REGISTRY",
    "PBSCollector",
    "ResticCollector",
    "RsyncCollector",
    "collect_target",
    "get_collector",
]
