"""Explainable lateral-movement detection.

Every remote authentication / host-to-host connection becomes a *candidate hop* and is scored by
additive, named signals (weights in ``Config.lateral_weights``). A remote login by itself scores
only 0.10, so ordinary remote activity stays below the alert threshold. Candidates below the
threshold are kept as *suppressed* evaluations so false-positive handling is auditable.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

from .attack import Indicator
from .baseline import Baseline
from .config import Config
from .correlate import CorrelationResult, Relationship
from .entities import classify_user
from .util import clamp, combine_noisy_or, epoch, iso

SEV_ORDER = ["low", "medium", "high", "critical"]


def _zone(name):
    """Business time zone; an unknown name falls back to UTC instead of crashing the analysis."""
    try:
        return ZoneInfo(name) if name else ZoneInfo("UTC")
    except Exception:
        return ZoneInfo("UTC")


@dataclass
class LateralAlert:
    alert_id: str
    timestamp: datetime
    src_host: str
    dst_host: str
    user: Optional[str]
    kind: str                 # remote_logon | failed_attempts | network_only
    outcome: str              # success | attempt_failed | inferred
    severity: str
    score: float
    evidence_status: str      # observed | inferred
    signals: List[dict]
    explanation: str
    supporting_event_ids: List[str]
    ports: List[int]
    logon_type: Optional[int]
    telemetry_gaps: List[str]
    relationship_ids: List[str]
    event_count: int = 1


@dataclass
class SuppressedHop:
    src_host: str
    dst_host: str
    user: Optional[str]
    kind: str
    score: float
    count: int
    first: datetime
    last: datetime
    signals: List[str]
    reason: str


@dataclass
class LateralResult:
    alerts: List[LateralAlert] = field(default_factory=list)
    suppressed: List[SuppressedHop] = field(default_factory=list)
    chain_links: List[Relationship] = field(default_factory=list)


def _cluster(items: list, tfn, gap_s: float) -> List[list]:
    out, cur = [], []
    for it in sorted(items, key=tfn):
        if cur and (tfn(it) - tfn(cur[-1])).total_seconds() > gap_s:
            out.append(cur)
            cur = []
        cur.append(it)
    if cur:
        out.append(cur)
    return out


def _severity(score: float, outcome: str) -> str:
    s = "critical" if score >= 0.85 else "high" if score >= 0.70 else "medium"
    if outcome != "success" and s == "critical":
        s = "high"       # unconfirmed hops (failed / inferred) are never rated critical
    return s


def _candidates(ctx: CorrelationResult, cfg: Config) -> List[dict]:
    cands: List[dict] = []
    # ---- successful remote logons, merged per (src, dst, user)
    by_key: Dict[tuple, List[Relationship]] = defaultdict(list)
    for r in ctx.rels("REMOTE_AUTH"):
        by_key[(r.src, r.dst, r.attrs.get("user"))].append(r)
    for (src, dst, user), rels in by_key.items():
        for cl in _cluster(rels, lambda r: r.timestamp, cfg.alert_merge_window_s):
            cands.append(dict(kind="remote_logon", t=cl[0].timestamp, t_end=cl[-1].timestamp, src=src, dst=dst,
                              user=user, rels=cl, ports=sorted({p for r in cl for p in r.attrs.get("ports", [])}),
                              logon_type=cl[0].attrs.get("logon_type"), count=len(cl),
                              event_ids=[i for r in cl for i in r.event_ids]))
    # ---- failed-logon bursts
    fkey: Dict[tuple, List[Relationship]] = defaultdict(list)
    for r in ctx.rels("REMOTE_AUTH_FAILURE"):
        fkey[(r.src, r.dst, r.attrs.get("user"))].append(r)
    for (src, dst, user), rels in fkey.items():
        for cl in _cluster(rels, lambda r: r.timestamp, cfg.failed_burst_window_s):
            if len(cl) >= cfg.failed_burst_min:
                cands.append(dict(kind="failed_attempts", t=cl[0].timestamp, t_end=cl[-1].timestamp, src=src,
                                  dst=dst, user=user, rels=cl,
                                  ports=sorted({p for r in cl for p in r.attrs.get("ports", [])}),
                                  logon_type=cl[0].attrs.get("logon_type"), count=len(cl),
                                  event_ids=[i for r in cl for i in r.event_ids]))
    # ---- network-only hops (no authentication record explains them)
    auth_times: Dict[tuple, List[datetime]] = defaultdict(list)   # (src, dst) -> auth timestamps, avoids a rescan per candidate
    for r in ctx.rels("REMOTE_AUTH", "REMOTE_AUTH_FAILURE"):
        auth_times[(r.src, r.dst)].append(r.timestamp)
    nkey: Dict[tuple, list] = defaultdict(list)
    for e in ctx.net_events:
        if e.source_host and e.destination_host and e.source_host != e.destination_host and e.destination_port:
            nkey[(e.source_host, e.destination_host, e.destination_port)].append(e)
    W = cfg.correlation_window_s
    for (src, dst, port), evs in nkey.items():
        for cl in _cluster(evs, lambda e: e.timestamp, cfg.alert_merge_window_s):
            lo, hi = cl[0].timestamp - timedelta(seconds=W), cl[-1].timestamp + timedelta(seconds=W)
            if any(lo <= t0 <= hi for t0 in auth_times.get((src, dst), ())):
                continue    # already explained by an authentication-based candidate
            cands.append(dict(kind="network_only", t=cl[0].timestamp, t_end=cl[-1].timestamp, src=src, dst=dst,
                              user=None, rels=[], ports=[port], logon_type=None, count=len(cl),
                              event_ids=[e.event_id for e in cl]))
    cands.sort(key=lambda c: (c["t"], c["src"], c["dst"], c["kind"]))
    return cands


def detect_lateral_movement(ctx: CorrelationResult, indicators: List[Indicator], base: Baseline,
                            cfg: Config) -> LateralResult:
    res = ctx.resolver
    W = cfg.lateral_weights
    tz = _zone(cfg.business_tz)

    tainted: Dict[str, Tuple[datetime, str]] = {}
    for ind in sorted(indicators, key=lambda i: i.timestamp or datetime.max.replace(tzinfo=tz)):
        if ind.compromise_signal and ind.status == "observed" and ind.confidence >= cfg.confirm_threshold \
                and ind.timestamp and ind.host_id not in tainted:
            tainted[ind.host_id] = (ind.timestamp, f"{ind.technique_id or ind.rule_id} indicator ({ind.rule_id})")
    entering: Dict[str, Dict[str, datetime]] = defaultdict(dict)
    fail_rels = ctx.rels("REMOTE_AUTH_FAILURE")
    fail_by_key: Dict[tuple, List[Relationship]] = defaultdict(list)
    for f in fail_rels:
        fail_by_key[(f.src, f.dst, f.attrs.get("user"))].append(f)

    alerts: List[LateralAlert] = []
    scored: List[Tuple[dict, float, List[dict]]] = []

    for c in _candidates(ctx, cfg):
        t, src, dst, kind = c["t"], c["src"], c["dst"], c["kind"]
        user = c["user"]
        signals: List[dict] = []

        def sig(name: str, detail: str):
            signals.append({"name": name, "weight": W[name], "detail": detail})

        # -- network-only: infer the account from follow-up activity by an account that already entered src
        if kind == "network_only":
            if c["ports"][0] in cfg.admin_ports:
                sig("admin_port_connection", f"connection to administrative port {c['ports'][0]}")
            lo, hi = epoch(t), epoch(t) + cfg.netonly_followup_window_s
            follow = [p for p in ctx.proc_by_host.get(dst, []) if lo < epoch(p.timestamp) <= hi]
            ent = {u: tt for u, tt in entering.get(src, {}).items() if tt < t}
            match = [p for p in follow if p.username in ent]
            if match:
                user = match[0].username
                c["event_ids"] = c["event_ids"] + [p.event_id for p in match[:5]]
                sig("credential_continuity",
                    f"'{user}' previously entered {src}; the same account then ran processes on {dst}")
                sig("followup_process_on_destination",
                    f"{len(match)} process start(s) on {dst} within {cfg.netonly_followup_window_s}s")
        else:
            sig("remote_logon" if kind == "remote_logon" else "failed_burst",
                f"remote logon of '{user}' to {dst} from {src}" if kind == "remote_logon"
                else f"{c['count']} failed logons of '{user}' against {dst} from {src}")

        # -- novelty
        if kind == "network_only":
            novel = base.is_novel(("netedge", src, dst, c["ports"][0]))
        else:
            novel = base.is_novel(("auth_edge", user, src, dst))
        if novel is True:
            sig("novel_edge", "this account/host/port relationship was not seen during the baseline window")
        elif novel is None:
            signals.append({"name": "novel_edge", "weight": 0.0,
                            "detail": "baseline window too short - novelty not evaluated"})

        if kind != "network_only":
            if classify_user(user, cfg) == "service" and res.role(src) == "workstation":
                sig("service_account_from_workstation", f"service account '{user}' used from workstation {src}")
            if c["ports"]:
                sig("network_corroboration", f"network flow on port(s) {c['ports']} within +/-{cfg.correlation_window_s}s")
            if any("remote_exec_artifact" in r.components for r in c["rels"]):
                sig("remote_exec_artifact", f"remote-execution artifact started on {dst} after the logon")
            if kind == "remote_logon":
                lt = t.astimezone(tz)
                h = lt.hour
                if not (cfg.business_hours[0] <= h < cfg.business_hours[1]) or lt.weekday() not in cfg.business_days:
                    sig("off_hours", f"logon at {h:02d}:00 ({cfg.business_tz}) outside business hours"
                        + ("" if lt.weekday() in cfg.business_days else " (non-business day)"))
                prior = [f for f in fail_by_key.get((src, dst, user), ())
                         if 0 < (t - f.timestamp).total_seconds() <= 1800]
                if prior:
                    sig("prior_failed_attempts", f"{len(prior)} failed logon(s) for '{user}' on {dst} in the prior 30 min")
            if user and entering.get(src, {}).get(user) and entering[src][user] < t:
                sig("credential_continuity", f"'{user}' had entered {src} earlier in this incident")

        # -- source already tainted?
        if src in tainted and tainted[src][0] < t:
            sig("source_tainted", f"{src} already showed attacker activity ({tainted[src][1]})")

        score = round(clamp(sum(s["weight"] for s in signals)), 2)
        outcome = {"remote_logon": "success", "failed_attempts": "attempt_failed", "network_only": "inferred"}[kind]
        if score >= cfg.alert_threshold:
            gaps: List[str] = []
            if kind == "network_only":
                gaps.append(f"No authentication record on {dst} explains this connection (destination auth log missing or not collected)")
            if not res.has_telemetry(dst):
                gaps.append(f"No telemetry received from {dst}; compromise there can be neither confirmed nor excluded")
            if src.startswith("ip:"):
                gaps.append("Source address could not be attributed to a known host")
            if not base.sufficient:
                gaps.append("Baseline window too short; novelty signals were not evaluated")
            what = {"success": "authenticated remotely to", "attempt_failed": "repeatedly failed to authenticate to",
                    "inferred": "connected (network-only evidence) to"}[outcome]
            expl = (f"{user or 'An unidentified account'} {what} {dst} from {src} starting {iso(t)}. "
                    f"Score {score:.2f} (alert threshold {cfg.alert_threshold:.2f}) from signals: "
                    + "; ".join(f"{s['name']} (+{s['weight']:.2f}): {s['detail']}" for s in signals if s["weight"]) + ".")
            alerts.append(LateralAlert(
                alert_id="", timestamp=t, src_host=src, dst_host=dst, user=user, kind=kind, outcome=outcome,
                severity=_severity(score, outcome), score=score,
                evidence_status="inferred" if outcome == "inferred" else "observed", signals=signals,
                explanation=expl, supporting_event_ids=list(dict.fromkeys(c["event_ids"])),
                ports=c["ports"], logon_type=c["logon_type"], telemetry_gaps=gaps,
                relationship_ids=[r.rel_id for r in c["rels"]], event_count=c["count"]))
            if outcome in ("success", "inferred"):
                tainted.setdefault(dst, (t, f"lateral movement from {src}"))
                if user:
                    entering[dst].setdefault(user, t)
        else:
            scored.append((c, score, signals))

    alerts.sort(key=lambda a: (a.timestamp, a.src_host, a.dst_host))
    for i, a in enumerate(alerts, 1):
        a.alert_id = f"LM-{i:03d}"

    # ---- suppressed (benign) evaluations, grouped for readability
    grp: Dict[tuple, dict] = {}
    for c, score, signals in scored:
        k = (c["src"], c["dst"], c["user"], c["kind"])
        g = grp.setdefault(k, dict(count=0, first=c["t"], last=c["t_end"], score=0.0, sig=[]))
        g["count"] += c["count"]
        g["last"] = max(g["last"], c["t_end"])
        if score >= g["score"]:
            g["score"], g["sig"] = score, [s["name"] for s in signals if s["weight"]]
    suppressed = [SuppressedHop(k[0], k[1], k[2], k[3], g["score"], g["count"], g["first"], g["last"], g["sig"],
                                f"score {g['score']:.2f} < threshold {cfg.alert_threshold:.2f}")
                  for k, g in grp.items()]
    suppressed.sort(key=lambda s: (-s.score, s.src_host, s.dst_host))

    return LateralResult(alerts, suppressed, link_alert_chain(alerts, cfg))


def link_alert_chain(alerts: List[LateralAlert], cfg: Config) -> List[Relationship]:
    """Link hop A->B to hop B->C when topology continues, time increases and the identity is the same.
    Shared identity alone is insufficient: the destination of the first hop must be the source of the second."""
    links = []
    ok = [a for a in alerts if a.outcome in ("success", "inferred")]
    for a1 in ok:
        for a2 in ok:
            if a1 is a2 or a1.dst_host != a2.src_host:
                continue
            dt_s = (a2.timestamp - a1.timestamp).total_seconds()
            if not (0 < dt_s <= cfg.chain_window_s):
                continue
            comps = {"topology_continuity": 0.40, "temporal_order": 0.20}
            reasons = [f"{a1.dst_host} is the destination of {a1.alert_id} and the source of {a2.alert_id}",
                       f"{a2.alert_id} follows {a1.alert_id} by {dt_s:.0f}s"]
            if a1.user and a1.user == a2.user:
                comps["same_identity"] = 0.20
                reasons.append(f"same account '{a1.user}' used on both hops")
            links.append(Relationship(
                f"R-CHAIN-{a1.alert_id}-{a2.alert_id}", "CHAIN_LINK", a1.alert_id, a2.alert_id, a1.timestamp,
                a2.timestamp, combine_noisy_or(comps), "inferred", reasons, comps,
                list(dict.fromkeys(a1.supporting_event_ids + a2.supporting_event_ids)),
                {"path": [a1.src_host, a1.dst_host, a2.dst_host]}))
    return links
