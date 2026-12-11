"""Evaluation against ground truth. Metrics are computed, never hard-coded.

IMPORTANT: ground truth comes from the same generator that produces the telemetry, and the next-target
truth is a designed sanity check. These numbers measure internal consistency and robustness to noise and
telemetry loss on synthetic data; they say nothing about real-world accuracy.
"""
from __future__ import annotations

import statistics
from typing import Dict, Iterable, List, Optional, Sequence, Set

from .config import Config
from .pipeline import analyze_events
from .ingest import ingest_files
from .entities import load_assets


def prf(pred: Set, truth: Set) -> Dict[str, Optional[float]]:
    tp = len(pred & truth)
    fp, fn = len(pred - truth), len(truth - pred)
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = (2 * p * r / (p + r)) if p and r else (0.0 if (p is not None and r is not None) else None)
    return dict(precision=p, recall=r, f1=f, tp=tp, fp=fp, fn=fn)


def evaluate(result, truth: dict, k: int = 3) -> dict:
    """Score an AnalysisResult against a ground-truth dict (see synthetic.generate)."""
    out: Dict[str, object] = {}
    # ---- event-level: events that contributed to indicators/alerts vs labelled attack events
    flagged = set()
    for i in result.indicators:
        if i.compromise_signal or i.status == "observed" or i.confidence >= 0.5:
            flagged |= set(i.event_ids)
    for a in result.alerts:
        flagged |= set(a.supporting_event_ids)
    attack = set(truth["attack_event_ids"])
    benign_total = len({e.event_id for e in result.events} - attack)
    ev = prf(flagged, attack)
    ev["false_positive_rate"] = (len(flagged - attack) / benign_total) if benign_total else None
    out["event_level"] = ev
    # ---- hosts (confirmed+probable) vs compromised hosts
    pred_hosts = {h for h, s in result.host_status.items() if s.status in ("confirmed", "probable")}
    out["host_level"] = prf(pred_hosts, set(truth["compromised_hosts"]))
    out["host_level"]["predicted"] = sorted(pred_hosts)
    # ---- lateral edges (success/inferred alerts only; attempts scored separately)
    pe = {(a.src_host, a.dst_host) for a in result.alerts if a.outcome in ("success", "inferred")}
    out["lateral_edges"] = prf(pe, {tuple(x) for x in truth["lateral_edges"]})
    pa = {(a.src_host, a.dst_host) for a in result.alerts if a.outcome == "attempt_failed"}
    out["attempted_edges"] = prf(pa, {tuple(x) for x in truth["attempted_edges"]})
    benign = {tuple(x) for x in truth["benign_remote_logons"]}
    alerted = {(a.src_host, a.dst_host) for a in result.alerts if a.outcome != "attempt_failed"}
    # a benign pair is a false alarm only if it alerted AND is not a true lateral edge
    fa = (alerted & benign) - {tuple(x) for x in truth["lateral_edges"]}
    out["benign_false_alarms"] = dict(count=len(fa), pairs=sorted(fa), benign_pairs=len(benign))
    # ---- techniques
    t_obs = {i.technique_id for i in result.indicators if i.technique_id and i.status == "observed"}
    t_inf = {i.technique_id for i in result.indicators if i.technique_id and i.status == "inferred"}
    exp_o, exp_i = set(truth["expected_techniques_observed"]), set(truth["expected_techniques_inferred"])
    out["techniques_all"] = prf(t_obs | t_inf, exp_o | exp_i)
    out["techniques_observed_vs_inferred_mismatch"] = sorted(
        (t_obs & exp_i) | (t_inf & exp_o))
    # ---- entry point
    eps = [i.entry_point["host"] for i in result.incidents if truth["entry_point"] in i.hosts]
    out["entry_point_correct"] = bool(eps) and eps[0] == truth["entry_point"]
    # ---- next targets
    nt = [r["host_id"] for i in result.incidents if truth["entry_point"] in i.hosts for r in i.risk_ranking]
    tset = set(truth["next_targets"])
    ranks = [nt.index(h) + 1 for h in tset if h in nt]
    out["next_targets"] = dict(
        ranking=nt[:5], hit_at_1=bool(nt[:1]) and nt[0] in tset, hit_at_k=any(h in tset for h in nt[:k]), k=k,
        recall_at_k=len([h for h in nt[:k] if h in tset]) / len(tset) if tset else None,
        mrr=(1.0 / min(ranks)) if ranks else 0.0,
        confirmed_excluded=not (set(nt) & pred_hosts))
    return out


def run_scenario(seed: int, telemetry_loss: float = 0.0, benign_scale: float = 1.0,
                 cfg: Optional[Config] = None) -> dict:
    """Generate in a temp dir, ingest from the files (full path incl. parsing), analyse, evaluate."""
    import tempfile
    from pathlib import Path
    from .synthetic import generate
    with tempfile.TemporaryDirectory() as td:
        truth = generate(seed, telemetry_loss, benign_scale, Path(td))
        items = [(p.name, p) for p in sorted(Path(td).iterdir())
                 if p.suffix in (".csv", ".json") and p.name not in ("assets.csv", "ground_truth.json")]
        ing = ingest_files(items, cfg)
        assets = load_assets(Path(td) / "assets.csv")
        res = analyze_events(ing.events, assets, cfg, None, ing.errors, ing.files)
    return evaluate(res, truth)


def _agg(vals: Sequence[Optional[float]]) -> Dict[str, Optional[float]]:
    v = [x for x in vals if x is not None]
    if not v:
        return dict(mean=None, min=None, max=None, n=0)
    return dict(mean=round(statistics.mean(v), 3), min=round(min(v), 3), max=round(max(v), 3), n=len(v))


def sweep(seeds: Iterable[int], losses: Iterable[float] = (0.0, 0.10, 0.25), cfg: Optional[Config] = None) -> dict:
    seeds = list(seeds)
    table = {}
    for loss in losses:
        runs = [run_scenario(s, loss, cfg=cfg) for s in seeds]
        table[str(loss)] = dict(
            runs=len(runs),
            host_f1=_agg([r["host_level"]["f1"] for r in runs]),
            host_recall=_agg([r["host_level"]["recall"] for r in runs]),
            host_precision=_agg([r["host_level"]["precision"] for r in runs]),
            lateral_edge_f1=_agg([r["lateral_edges"]["f1"] for r in runs]),
            event_precision=_agg([r["event_level"]["precision"] for r in runs]),
            event_recall=_agg([r["event_level"]["recall"] for r in runs]),
            event_fpr=_agg([r["event_level"]["false_positive_rate"] for r in runs]),
            technique_f1=_agg([r["techniques_all"]["f1"] for r in runs]),
            entry_point_accuracy=round(sum(r["entry_point_correct"] for r in runs) / len(runs), 3),
            benign_false_alarm_runs=sum(1 for r in runs if r["benign_false_alarms"]["count"]),
            next_hit_at_3=round(sum(r["next_targets"]["hit_at_k"] for r in runs) / len(runs), 3),
            next_hit_at_1=round(sum(r["next_targets"]["hit_at_1"] for r in runs) / len(runs), 3),
            next_mrr=_agg([r["next_targets"]["mrr"] for r in runs]),
            confirmed_always_excluded=all(r["next_targets"]["confirmed_excluded"] for r in runs))
    return table
