"""First-seen baseline used for novelty signals.

The first ``baseline_min_hours`` of the dataset form the baseline window. A key (domain, edge,
process-on-host, ...) is *novel* if it was first seen after that window. If the dataset has no
data beyond the window, novelty cannot be assessed and ``is_novel`` returns ``None`` so detectors
neither reward nor penalise it silently.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Dict, Optional

from . import schema as S
from .config import Config
from .correlate import CorrelationResult


class Baseline:
    def __init__(self, ctx: CorrelationResult, cfg: Config):
        self.cfg = cfg
        times = [e.timestamp for e in ctx.events]
        self.start: Optional[datetime] = min(times) if times else None
        self.end: Optional[datetime] = max(times) if times else None
        self.baseline_end: Optional[datetime] = (
            self.start + timedelta(hours=cfg.baseline_min_hours) if self.start else None)
        self.first_seen: Dict[tuple, datetime] = {}
        for e in ctx.events:
            if e.event_type == S.DNS_QUERY and e.domain:
                self._see(("domain", e.domain), e.timestamp)
            elif e.event_type == S.PROCESS_START and e.host_id and e.process_name:
                self._see(("proc", e.host_id, e.process_name), e.timestamp)
            elif e.event_type == S.NETWORK_CONN and e.source_host and e.destination_host and e.destination_port:
                self._see(("netedge", e.source_host, e.destination_host, e.destination_port), e.timestamp)
        for r in ctx.rels("REMOTE_AUTH", "REMOTE_AUTH_FAILURE"):
            self._see(("auth_edge", r.attrs.get("user"), r.src, r.dst), r.timestamp)

    def _see(self, key: tuple, t: datetime) -> None:
        cur = self.first_seen.get(key)
        if cur is None or t < cur:
            self.first_seen[key] = t

    @property
    def sufficient(self) -> bool:
        return bool(self.end and self.baseline_end and self.end > self.baseline_end)

    def is_novel(self, key: tuple) -> Optional[bool]:
        if not self.sufficient:
            return None
        fs = self.first_seen.get(key)
        if fs is None:
            return True
        return fs >= self.baseline_end  # type: ignore[operator]
