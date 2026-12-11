"""End-to-end analysis pipeline: ingest -> resolve -> correlate -> detect -> reconstruct -> rank."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from . import schema as S
from .attack import Indicator, load_mapping, map_alerts, run_detectors
from .baseline import Baseline
from .config import Config
from .correlate import CorrelationResult, correlate
from .entities import Asset, EntityResolver, load_assets
from .ingest import IngestError, IngestResult, ingest_files
from .lateral import LateralResult, detect_lateral_movement
from .reconstruct import HostStatus, Incident, assess_hosts, build_incidents
from .risk import rank_next_targets
from .schema import Event


@dataclass
class AnalysisResult:
    cfg: Config
    mapping: dict
    events: List[Event]
    ingest_errors: List[IngestError]
    file_summaries: List[dict]
    resolver: EntityResolver
    ctx: CorrelationResult
    baseline: Baseline
    indicators: List[Indicator]
    lateral: LateralResult
    host_status: Dict[str, HostStatus]
    incidents: List[Incident]
    warnings: List[str] = field(default_factory=list)

    @property
    def alerts(self):
        return self.lateral.alerts

    @property
    def relationships(self):
        return self.ctx.relationships + self.lateral.chain_links


def analyze_events(events: List[Event], assets: Optional[List[Asset]] = None, cfg: Optional[Config] = None,
                   mapping: Optional[dict] = None, ingest_errors: Optional[List[IngestError]] = None,
                   file_summaries: Optional[List[dict]] = None) -> AnalysisResult:
    cfg = cfg or Config()
    mapping = mapping or load_mapping()
    warnings: List[str] = []

    resolver = EntityResolver(assets, cfg)
    events = resolver.resolve_events(events)
    ctx = correlate(events, resolver, cfg)
    base = Baseline(ctx, cfg)
    if not base.sufficient:
        warnings.append(f"Telemetry spans less than {cfg.baseline_min_hours}h: novelty-based signals are "
                        "disabled (no reliable baseline).")
    if ctx.undated:
        warnings.append(f"{len(ctx.undated)} event(s) without a usable timestamp were excluded from correlation "
                        "and the timeline (still listed in the event table).")
    if not assets:
        warnings.append("No asset inventory supplied: host identity relies on telemetry only and criticality is "
                        "unavailable.")

    indicators = run_detectors(ctx, mapping, cfg, base)
    lateral = detect_lateral_movement(ctx, indicators, base, cfg)
    baseline_activity = (base.start is not None and base.baseline_end is not None and (
        any(i.timestamp is not None and base.start <= i.timestamp < base.baseline_end for i in indicators)
        or any(base.start <= a.timestamp < base.baseline_end for a in lateral.alerts)
    ))
    if baseline_activity:
        warnings.append("Detected attacker-related activity falls inside the baseline window; "
                        "the baseline may include attacker behavior.")
    if cfg.confirm_threshold < cfg.alert_threshold:
        warnings.append("Confirmation threshold is below the alert threshold; some alerts may be treated "
                        "as confirmed at a lower score.")
    indicators += map_alerts(lateral.alerts, mapping)
    indicators.sort(key=lambda i: (i.timestamp is None, i.timestamp, i.rule_id, i.host_id))
    for n, ind in enumerate(indicators, 1):
        ind.indicator_id = f"IND-{n:03d}"

    hs = assess_hosts(ctx, resolver, indicators, lateral.alerts, cfg)
    incidents = build_incidents(hs, lateral.alerts, indicators, cfg)
    for inc in incidents:
        inc.risk_ranking = rank_next_targets(inc, ctx, hs, lateral.alerts, cfg, indicators)

    return AnalysisResult(cfg, mapping, events, ingest_errors or [], file_summaries or [], resolver, ctx, base,
                          indicators, lateral, hs, incidents, warnings)


def analyze_files(items: List[Tuple[str, Union[bytes, str, Path]]], assets_content=None,
                  cfg: Optional[Config] = None, type_overrides: Optional[dict] = None) -> AnalysisResult:
    cfg = cfg or Config()
    ing: IngestResult = ingest_files(items, cfg, type_overrides)
    assets = load_assets(assets_content) if assets_content is not None else None
    return analyze_events(ing.events, assets, cfg, None, ing.errors, ing.files)


def analyze_directory(directory: Union[str, Path], cfg: Optional[Config] = None) -> AnalysisResult:
    d = Path(directory)
    items, assets = [], None
    for p in sorted(d.iterdir()):
        if p.name == "assets.csv":
            assets = p
        elif p.suffix.lower() in (".csv", ".json", ".jsonl") and p.name != "ground_truth.json":
            items.append((p.name, p))
    return analyze_files(items, assets, cfg)
