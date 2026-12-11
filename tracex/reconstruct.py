"""Host compromise assessment, incident grouping, timeline and stage reconstruction.

Status vocabulary (kept separate on purpose):
  confirmed  - observed evidence on the host's own telemetry (observed high-confidence indicator,
               or an observed successful remote logon whose alert score >= confirm_threshold)
  probable   - strong but inferred evidence (e.g. network-only hop corroborated by activity)
  suspected  - weak / partial evidence
  no_evidence- nothing indicates compromise (this is NOT proof of cleanliness, especially without telemetry)
Predicted next targets are produced separately by ``risk.py`` and never mix with these statuses.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

from .attack import TACTIC_ORDER, Indicator
from .config import Config
from .correlate import CorrelationResult
from .entities import EntityResolver
from .lateral import LateralAlert, SEV_ORDER
from .util import iso

LEVEL = {"no_evidence": 0, "suspected": 1, "probable": 2, "confirmed": 3}


@dataclass
class HostStatus:
    host_id: str
    status: str = "no_evidence"
    role: str = "unknown"
    criticality: Optional[float] = None
    has_telemetry: bool = False
    first_evidence: Optional[datetime] = None
    evidence: List[str] = field(default_factory=list)
    indicator_ids: List[str] = field(default_factory=list)
    alert_ids: List[str] = field(default_factory=list)
    attempted_from: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


@dataclass
class Incident:
    incident_id: str
    hosts: List[str]
    entry_point: dict
    severity: str
    start: Optional[datetime]
    end: Optional[datetime]
    alert_ids: List[str]
    indicator_ids: List[str]
    timeline: List[dict]
    stages: List[dict]
    attempted_targets: List[dict]
    summary: str
    risk_ranking: List[dict] = field(default_factory=list)


def assess_hosts(ctx: CorrelationResult, resolver: EntityResolver, indicators: List[Indicator],
                 alerts: List[LateralAlert], cfg: Config) -> Dict[str, HostStatus]:
    hs: Dict[str, HostStatus] = {}

    def get(h: str) -> HostStatus:
        if h not in hs:
            hs[h] = HostStatus(h, role=resolver.role(h), criticality=resolver.criticality(h),
                               has_telemetry=resolver.has_telemetry(h))
        return hs[h]

    for h in resolver.all_hosts():
        get(h)

    def raise_to(h: str, level: str, why: str, t: Optional[datetime], ind: str = None, alert: str = None):
        if h.startswith("ip:"):
            return
        s = get(h)
        if LEVEL[level] > LEVEL[s.status]:
            s.status = level
        s.evidence.append(why)
        if ind:
            s.indicator_ids.append(ind)
        if alert:
            s.alert_ids.append(alert)
        if t and (s.first_evidence is None or t < s.first_evidence):
            s.first_evidence = t

    for ind in indicators:
        if ind.alert_id:
            continue
        if ind.compromise_signal and ind.status == "observed" and ind.confidence >= cfg.confirm_threshold:
            raise_to(ind.host_id, "confirmed", f"{ind.technique_id or ind.rule_id}: {ind.explanation}",
                     ind.timestamp, ind=ind.indicator_id)
        elif ind.details.get("attempt_only"):
            # an attempt against this host (e.g. failed-logon burst) is not evidence that it is compromised
            s = get(ind.host_id)
            s.indicator_ids.append(ind.indicator_id)
            s.notes.append(f"{ind.technique_id or ind.rule_id}: attempted against this host, not achieved ({ind.indicator_id})")
        elif ind.status == "inferred" and ind.confidence >= 0.5:
            raise_to(ind.host_id, "suspected", f"{ind.technique_id or ind.rule_id} (inferred): {ind.explanation}",
                     ind.timestamp, ind=ind.indicator_id)
        else:
            s = get(ind.host_id)
            s.indicator_ids.append(ind.indicator_id)   # context only; does not change status

    for a in alerts:
        if a.outcome == "attempt_failed":
            s = get(a.dst_host)
            s.attempted_from.append(a.src_host)
            s.notes.append(f"{a.event_count} failed logons from {a.src_host} ({a.alert_id}) - attempted, not achieved")
            s.alert_ids.append(a.alert_id)
            continue
        if a.outcome == "success" and a.score >= cfg.confirm_threshold:
            lvl = "confirmed"
        elif a.outcome == "inferred" and a.score >= cfg.confirm_threshold:
            lvl = "probable"
        else:
            lvl = "suspected"
        raise_to(a.dst_host, lvl, f"{a.alert_id}: {a.explanation}", a.timestamp, alert=a.alert_id)
        if a.score >= cfg.confirm_threshold:
            raise_to(a.src_host, "probable", f"{a.alert_id}: source of a high-confidence lateral hop to {a.dst_host}",
                     a.timestamp, alert=a.alert_id)

    for s in hs.values():
        if not s.has_telemetry:
            s.notes.append("No telemetry received from this host: compromise can neither be confirmed nor excluded")
    return hs


# --------------------------------------------------------------------------- timeline
def build_timeline(hosts: List[str], indicators: List[Indicator], alerts: List[LateralAlert]) -> List[dict]:
    hs = set(hosts)
    by_alert = {i.alert_id: i for i in indicators if i.alert_id}
    entries: List[dict] = []
    for i in indicators:
        if i.alert_id or i.host_id not in hs:
            continue
        entries.append(dict(timestamp=i.timestamp, host=i.host_id, tactic=i.tactic, tactic_id=i.tactic_id,
                            technique_id=i.technique_id, technique_name=i.technique_name, status=i.status,
                            confidence=i.confidence, title=(i.technique_id or i.tactic) + " - " + i.technique_name,
                            detail=i.explanation, event_ids=i.event_ids, kind="indicator", ref_id=i.indicator_id,
                            severity=None))
    for a in alerts:
        if a.src_host not in hs and a.dst_host not in hs:
            continue
        m = by_alert.get(a.alert_id)
        if a.outcome == "attempt_failed":
            tactic, tid, tech, tname = "Credential Access", "TA0006", None, "Failed remote logon burst (attempt)"
            status, conf = "observed", a.score
        else:
            tactic, tid = (m.tactic, m.tactic_id) if m else ("Lateral Movement", "TA0008")
            tech, tname = (m.technique_id, m.technique_name) if m else (None, "Lateral movement")
            status = m.status if m else a.evidence_status
            conf = m.confidence if m else a.score
        entries.append(dict(timestamp=a.timestamp, host=a.dst_host, tactic=tactic, tactic_id=tid, technique_id=tech,
                            technique_name=tname, status=status, confidence=conf,
                            title=f"{'Attempted' if a.outcome == 'attempt_failed' else 'Lateral movement'} "
                                  f"{a.src_host} \u2192 {a.dst_host}" + (f" as {a.user}" if a.user else ""),
                            detail=a.explanation, event_ids=a.supporting_event_ids, kind="alert",
                            ref_id=a.alert_id, severity=a.severity))
    order = {t: i for i, t in enumerate(TACTIC_ORDER)}
    entries.sort(key=lambda e: (e["timestamp"], order.get(e["tactic"], 99), e["ref_id"]))
    return entries


def build_stages(timeline: List[dict]) -> List[dict]:
    st: Dict[str, dict] = {}
    for e in timeline:
        s = st.setdefault(e["tactic"], dict(tactic=e["tactic"], tactic_id=e["tactic_id"], first=e["timestamp"],
                                            last=e["timestamp"], hosts=set(), techniques={}, statuses=set()))
        s["first"], s["last"] = min(s["first"], e["timestamp"]), max(s["last"], e["timestamp"])
        s["hosts"].add(e["host"])
        s["statuses"].add(e["status"])
        key = e["technique_id"] or "(tactic-level)"
        prev = s["techniques"].get(key)
        if prev is None or (prev["status"] == "inferred" and e["status"] == "observed"):
            s["techniques"][key] = dict(id=e["technique_id"], name=e["technique_name"], status=e["status"])
    order = {t: i for i, t in enumerate(TACTIC_ORDER)}
    out = []
    for s in sorted(st.values(), key=lambda x: order.get(x["tactic"], 99)):
        out.append(dict(tactic=s["tactic"], tactic_id=s["tactic_id"], first=s["first"], last=s["last"],
                        hosts=sorted(s["hosts"]), techniques=list(s["techniques"].values()),
                        status="observed" if "observed" in s["statuses"] else "inferred"))
    return out


# --------------------------------------------------------------------------- incidents
def build_incidents(hs: Dict[str, HostStatus], alerts: List[LateralAlert], indicators: List[Indicator],
                    cfg: Config) -> List[Incident]:
    members = {h for h, s in hs.items() if s.status != "no_evidence"}
    parent = {h: h for h in members}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a in alerts:
        if a.outcome != "attempt_failed" and a.src_host in members and a.dst_host in members:
            parent[find(a.src_host)] = find(a.dst_host)
    groups: Dict[str, List[str]] = defaultdict(list)
    for h in members:
        groups[find(h)].append(h)

    incidents: List[Incident] = []
    for hosts in groups.values():
        hosts = sorted(hosts)
        if not cfg.suspected_only_incidents and not any(
                hs[h].status in ("confirmed", "probable") for h in hosts):
            continue
        hset = set(hosts)
        inc_alerts = [a for a in alerts if a.src_host in hset or a.dst_host in hset]
        inc_inds = [i for i in indicators if i.host_id in hset]
        timeline = build_timeline(hosts, indicators, alerts)
        stages = build_stages(timeline)
        affected = [h for h in hosts if hs[h].status in ("confirmed", "probable")]

        inbound = {a.dst_host for a in alerts if a.outcome != "attempt_failed" and a.src_host in hset
                   and a.dst_host in hset and a.score >= cfg.alert_threshold}
        pool = [h for h in (affected or hosts) if h not in inbound] or (affected or hosts)
        pool.sort(key=lambda h: (hs[h].first_evidence is None, hs[h].first_evidence, h))
        ep_host = pool[0]
        phish = next((i for i in indicators if i.host_id == ep_host and i.technique_id == "T1566.001"), None)
        observed_sig = any(i.host_id == ep_host and i.compromise_signal and i.status == "observed" for i in indicators)
        entry = dict(
            host=ep_host, time=hs[ep_host].first_evidence,
            confidence=0.8 if observed_sig and ep_host not in inbound else 0.5,
            vector=("Possible malicious Office attachment (inferred; no e-mail telemetry)" if phish
                    else "Initial-access vector not observed in the available telemetry"),
            basis=[f"Earliest host with attacker evidence ({iso(hs[ep_host].first_evidence)})",
                   "No inbound lateral-movement alert from another incident host"],
            caveat="This is the earliest compromised host visible in the supplied telemetry; an earlier "
                   "victim may exist in telemetry that was not collected.")
        sev_alerts = [a.severity for a in inc_alerts if a.outcome != "attempt_failed"]
        sev = max(sev_alerts, key=SEV_ORDER.index) if sev_alerts else (
            "high" if any(i.compromise_signal and i.status == "observed" and i.confidence >= 0.8 for i in inc_inds)
            else "medium")
        if len(affected) >= 3 and SEV_ORDER.index(sev) < SEV_ORDER.index("critical"):
            sev = "critical"
        times = [e["timestamp"] for e in timeline]
        attempted = [dict(host=h, from_hosts=sorted(set(hs[h].attempted_from)),
                          alert_ids=[a.alert_id for a in alerts if a.dst_host == h and a.outcome == "attempt_failed"])
                     for h in sorted(hs) if hs[h].attempted_from and
                     any(src in hset for src in hs[h].attempted_from)]
        conf_n = sum(1 for h in hosts if hs[h].status == "confirmed")
        prob_n = sum(1 for h in hosts if hs[h].status == "probable")
        summary = (f"{len(hosts)} host(s) show attacker evidence ({conf_n} confirmed, {prob_n} probable). "
                   f"Earliest visible compromise: {ep_host} at {iso(hs[ep_host].first_evidence)}. "
                   f"{sum(1 for a in inc_alerts if a.outcome != 'attempt_failed')} lateral-movement alert(s), "
                   f"{len(stages)} ATT&CK tactic stage(s) represented.")
        incidents.append(Incident("", hosts, entry, sev, min(times) if times else None, max(times) if times else None,
                                  [a.alert_id for a in inc_alerts], [i.indicator_id for i in inc_inds], timeline,
                                  stages, attempted, summary))
    incidents.sort(key=lambda i: (i.start is None, i.start, i.hosts))
    for n, inc in enumerate(incidents, 1):
        inc.incident_id = f"INC-{n:03d}"
    return incidents
