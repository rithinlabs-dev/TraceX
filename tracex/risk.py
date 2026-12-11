"""Explainable next-target risk baseline.

The score is a weighted average of five bounded factors (each in [0,1]). It is a *relative risk
index*, not a probability: it has not been calibrated against real outcomes and must not be read
as "% chance of compromise". Hosts already confirmed/probable are excluded from the candidate list.
Factors without data (e.g. no criticality in the asset inventory) are dropped and the remaining
weights renormalised; the breakdown shows which factors were available.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Dict, List

import networkx as nx

from . import schema as S
from .config import Config
from .correlate import CorrelationResult
from .lateral import LateralAlert
from .reconstruct import HostStatus, Incident

LABELS = {
    "direct_connectivity": "Connections from affected hosts",
    "suspicious_auth": "Suspicious authentication relationships",
    "graph_proximity": "Position in the communication graph",
    "identity_reach": "Compromised-identity reach",
    "asset_criticality": "Asset criticality",
}
DISCLAIMER = ("Relative risk index (0-1) from an explainable heuristic. It is NOT a calibrated probability "
              "of compromise.")


def rank_next_targets(incident: Incident, ctx: CorrelationResult, hs: Dict[str, HostStatus],
                      alerts: List[LateralAlert], cfg: Config, indicators=None) -> List[dict]:
    res = ctx.resolver
    affected = {h for h in incident.hosts if hs[h].status in ("confirmed", "probable")}
    if not affected:
        return []
    comp_time = {h: hs[h].first_evidence for h in affected}
    inc_alerts = [a for a in alerts if a.src_host in incident.hosts or a.dst_host in incident.hosts]
    comp_users = {a.user for a in inc_alerts if a.user and a.outcome in ("success", "inferred")}
    inc_hosts = set(incident.hosts)
    # users on observed compromise-signal indicators located on incident hosts
    comp_users |= {i.username for i in (indicators or [])
                   if i.compromise_signal and i.status == "observed" and i.host_id in inc_hosts and i.username}
    comp_users.discard(None)

    # ---- communication graph + per-pair statistics
    G = nx.DiGraph()
    pair = defaultdict(lambda: {"pre": 0, "post": 0, "ports": Counter(), "fail": 0, "succ_post": 0})
    def post(src, t):
        ct = comp_time.get(src)
        return ct is not None and t is not None and t >= ct
    for e in ctx.net_events:
        a, b = e.source_host, e.destination_host
        if a and b and a != b:
            G.add_edge(a, b)
            if a in affected:
                p = pair[(a, b)]
                p["post" if post(a, e.timestamp) else "pre"] += 1
                if e.destination_port:
                    p["ports"][e.destination_port] += 1
    for e in ctx.auth_events:
        a, b = e.source_host, e.host_id
        if a and b and a != b:
            G.add_edge(a, b)
            if a in affected:
                p = pair[(a, b)]
                if e.event_type == S.AUTH_FAILURE:
                    p["fail"] += 1
                elif e.event_type == S.AUTH_SUCCESS and post(a, e.timestamp):
                    p["succ_post"] += 1

    hop = {}
    for a in affected:
        if a in G:
            for h, d in nx.single_source_shortest_path_length(G, a).items():
                if h not in affected and d >= 1:
                    hop[h] = min(hop.get(h, 99), d)

    succ_by_user_host = Counter((e.username, e.host_id) for e in ctx.auth_events if e.event_type == S.AUTH_SUCCESS)
    failed_alert = {}
    for a in inc_alerts:
        if a.outcome == "attempt_failed":
            failed_alert[a.dst_host] = max(failed_alert.get(a.dst_host, 0), a.score)

    out: List[dict] = []
    for c in res.all_hosts():
        if c in affected:
            continue
        factors = []
        # f1 direct connectivity
        n_eff, ev, ports = 0.0, [], set()
        for a in affected:
            p = pair.get((a, c))
            if not p:
                continue
            tot = p["pre"] + p["post"]
            if tot:
                n_eff += p["post"] + 0.5 * p["pre"]
                ports |= set(p["ports"])
                top = ", ".join(f"tcp/{k}" for k, _ in p["ports"].most_common(3))
                ev.append(f"{a}\u2192{c} {top}: {tot} connection record(s) ({p['post']} after / {p['pre']} before compromise of {a})")
        pf = 1.0 if (ports & set(cfg.sensitive_ports)) else 0.6
        infra_only = bool(ports) and ports <= set(cfg.infrastructure_ports)
        infra_factor = cfg.infrastructure_port_factor if infra_only else 1.0
        v1 = (min(1.0, math.log1p(n_eff) / math.log1p(cfg.connectivity_saturation))
              * pf * infra_factor) if n_eff else 0.0
        connectivity_detail = "; ".join(ev) or "no connections from affected hosts"
        if infra_only and n_eff and infra_factor < 1.0:
            connectivity_detail += (f"; routine infrastructure-port traffic down-weighted by "
                                    f"{infra_factor:.2f}")
        factors.append(("direct_connectivity", v1, True, connectivity_detail))
        # f2 suspicious authentication
        fails = sum(pair[(a, c)]["fail"] for a in affected if (a, c) in pair)
        succ = sum(pair[(a, c)]["succ_post"] for a in affected if (a, c) in pair)
        v2 = max(min(1.0, fails / cfg.failed_saturation), failed_alert.get(c, 0.0), 0.3 if succ else 0.0)
        d2 = []
        if fails:
            d2.append(f"{fails} failed remote logon(s) against {c} from affected hosts")
        if succ:
            d2.append(f"{succ} successful remote logon(s) to {c} from affected hosts after compromise (not alerted)")
        factors.append(("suspicious_auth", v2, True, "; ".join(d2) or "no suspicious authentication toward this host"))
        # f3 proximity
        h = hop.get(c)
        factors.append(("graph_proximity", (1.0 / h) if h else 0.0, True,
                        f"{h} hop(s) from the nearest affected host in the observed communication graph" if h
                        else "not reachable from affected hosts in the observed graph"))
        # f4 identity reach
        if comp_users:
            reach = [u for u in comp_users if succ_by_user_host.get((u, c), 0) > 0]
            factors.append(("identity_reach", len(reach) / len(comp_users), True,
                            ("compromised account(s) with prior successful logons here: " + ", ".join(sorted(reach)))
                            if reach else "no compromised account has authenticated here in the data"))
        else:
            factors.append(("identity_reach", 0.0, False, "no compromised accounts identified"))
        # f5 criticality
        crit = res.criticality(c)
        factors.append(("asset_criticality", (min(crit, 5.0) / 5.0) if crit is not None else 0.0, crit is not None,
                        f"criticality {crit:g}/5 from asset inventory" if crit is not None
                        else "criticality not available in asset inventory"))

        evidence_factors = [f for f in factors if f[0] != "asset_criticality" and f[1] > 0]
        if not evidence_factors:
            continue   # no link to the incident beyond importance: not a credible candidate
        avail_w = sum(cfg.risk_weights[n] for n, _, ok, _ in factors if ok)
        rows, score = [], 0.0
        for name, v, ok, detail in factors:
            w_eff = (cfg.risk_weights[name] / avail_w) if ok and avail_w else 0.0
            contrib = w_eff * v
            score += contrib
            rows.append(dict(name=name, label=LABELS[name], weight=round(w_eff, 3), value=round(v, 3),
                             contribution=round(contrib, 3), available=ok, detail=detail))
        notes = []
        if not res.has_telemetry(c):
            notes.append("No telemetry from this host - cannot confirm or exclude compromise")
        st = hs[c].status if c in hs else "no_evidence"
        out.append(dict(host_id=c, score=round(min(1.0, score), 3), factors=rows,
                        label="Suspected (weak evidence) - also a candidate" if st == "suspected"
                        else "Predicted next target (not confirmed)",
                        host_status=st, role=res.role(c), criticality=crit, notes=notes,
                        top_sources=sorted({a for a in affected if (a, c) in pair})))
    out.sort(key=lambda r: (-r["score"], r["host_id"]))
    for i, r in enumerate(out, 1):
        r["rank"] = i
    return out

