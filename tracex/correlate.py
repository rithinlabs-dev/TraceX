"""Cross-host correlation. Every relationship records *why* it exists and an interpretable
confidence (noisy-OR over independent evidence components).

Rules enforced here
* A shared username or a shared IP address alone never creates a cross-host relationship.
* Host-to-host relationships come only from records that name both endpoints (auth source IP,
  network flow) or from time-bounded follow-up evidence on the destination host.
* ``evidence_status``: 'observed' = a record directly names both ends; 'inferred' = derived.

For host-level kinds ``src``/``dst`` are host IDs (or ``ip:<addr>`` / ``domain:<name>``);
for process-level kinds they are event IDs.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from . import schema as S
from .config import Config
from .entities import EntityResolver, is_internal, is_loopback
from .schema import Event
from .util import combine_noisy_or, epoch


@dataclass
class Relationship:
    rel_id: str
    kind: str
    src: str
    dst: str
    timestamp: Optional[datetime]
    last_timestamp: Optional[datetime]
    confidence: float
    evidence_status: str
    reasons: List[str] = field(default_factory=list)
    components: Dict[str, float] = field(default_factory=dict)
    event_ids: List[str] = field(default_factory=list)
    attrs: dict = field(default_factory=dict)


class ProcessIndex:
    """Process ancestry reconstruction using (host, pid) with a bounded reuse window."""

    def __init__(self, events: List[Event], cfg: Config):
        self.cfg = cfg
        self.by_host_pid: Dict[Tuple[str, int], List[Event]] = defaultdict(list)
        for e in events:
            if e.event_type == S.PROCESS_START and e.process_id is not None and e.host_id and e.timestamp:
                self.by_host_pid[(e.host_id, e.process_id)].append(e)
        for lst in self.by_host_pid.values():
            lst.sort(key=lambda x: x.timestamp)

    def parent_of(self, e: Event) -> Optional[Event]:
        if e.parent_process_id is None or e.timestamp is None or not e.host_id:
            return None
        best = None
        for c in self.by_host_pid.get((e.host_id, e.parent_process_id), []):
            if c is e:
                continue
            if c.timestamp > e.timestamp:
                break
            if (e.timestamp - c.timestamp).total_seconds() > self.cfg.pid_reuse_window_s:
                continue
            if e.parent_process_name and c.process_name and e.parent_process_name != c.process_name:
                continue
            best = c
        return best

    def ancestors(self, e: Event, max_depth: int = 8) -> List[Event]:
        out, seen, cur = [], {id(e)}, e
        for _ in range(max_depth):
            p = self.parent_of(cur)
            if p is None or id(p) in seen:
                break
            out.append(p)
            seen.add(id(p))
            cur = p
        return out

    def ancestor_names(self, e: Event, max_depth: int = 8) -> List[str]:
        anc = self.ancestors(e, max_depth)
        names = [a.process_name for a in anc if a.process_name]
        last = anc[-1] if anc else e
        if last.parent_process_name and self.parent_of(last) is None:
            names.append(last.parent_process_name)  # parent known by name only (incomplete telemetry)
        return names


@dataclass
class CorrelationResult:
    events: List[Event]
    undated: List[Event]
    by_id: Dict[str, Event]
    relationships: List[Relationship]
    proc: ProcessIndex
    process_events: List[Event]
    dns_events: List[Event]
    net_events: List[Event]
    auth_events: List[Event]
    proc_by_host: Dict[str, List[Event]]
    resolver: EntityResolver
    cfg: Config

    def rels(self, *kinds: str) -> List[Relationship]:
        return [r for r in self.relationships if r.kind in kinds]


class _Ids:
    def __init__(self):
        self.n = 0

    def new(self, kind: str) -> str:
        self.n += 1
        return f"R-{kind[:4]}-{self.n:05d}"


def _slice(times: List[float], items: list, lo: float, hi: float) -> list:
    return items[bisect_left(times, lo):bisect_right(times, hi)]


def correlate(events: List[Event], resolver: EntityResolver, cfg: Config) -> CorrelationResult:
    dated = sorted((e for e in events if e.timestamp), key=lambda e: (e.timestamp, e.event_id))
    undated = [e for e in events if not e.timestamp]
    by_id = {e.event_id: e for e in events}
    proc = ProcessIndex(dated, cfg)
    ids = _Ids()
    rels: List[Relationship] = []

    process_events = [e for e in dated if e.event_type == S.PROCESS_START]
    dns_events = [e for e in dated if e.event_type == S.DNS_QUERY]
    net_events = [e for e in dated if e.event_type == S.NETWORK_CONN]
    auth_events = [e for e in dated if e.event_type in (S.AUTH_SUCCESS, S.AUTH_FAILURE)]

    # ---- indexes
    net_pair_t: Dict[Tuple[str, str], List[float]] = defaultdict(list)
    net_pair_e: Dict[Tuple[str, str], List[Event]] = defaultdict(list)
    net_hostdst_t: Dict[Tuple[str, str], List[float]] = defaultdict(list)
    net_hostdst_e: Dict[Tuple[str, str], List[Event]] = defaultdict(list)
    for e in net_events:
        if e.source_ip and e.destination_ip:
            net_pair_t[(e.source_ip, e.destination_ip)].append(epoch(e.timestamp))
            net_pair_e[(e.source_ip, e.destination_ip)].append(e)
        if e.host_id and e.destination_ip:
            net_hostdst_t[(e.host_id, e.destination_ip)].append(epoch(e.timestamp))
            net_hostdst_e[(e.host_id, e.destination_ip)].append(e)
    user_host_t: Dict[Tuple[str, str], List[float]] = defaultdict(list)
    proc_by_host: Dict[str, List[Event]] = defaultdict(list)
    proc_t: Dict[str, List[float]] = defaultdict(list)
    for e in dated:
        if e.username and e.host_id and e.event_type in (S.PROCESS_START, S.AUTH_SUCCESS, S.DNS_QUERY):
            user_host_t[(e.username, e.host_id)].append(epoch(e.timestamp))
        if e.event_type == S.PROCESS_START and e.host_id:
            proc_by_host[e.host_id].append(e)
            proc_t[e.host_id].append(epoch(e.timestamp))

    # ---- 1. process ancestry
    for e in process_events:
        parent = proc.parent_of(e)
        if parent:
            delta = (e.timestamp - parent.timestamp).total_seconds()
            comps = {"pid_match": 0.80, "time_order": 0.10, "name_consistent": 0.50 if e.parent_process_name else 0.0}
            rels.append(Relationship(
                ids.new("PROCESS_PARENT"), "PROCESS_PARENT", parent.event_id, e.event_id, e.timestamp, e.timestamp,
                combine_noisy_or(comps), "observed",
                [f"parent pid {e.parent_process_id} on {e.host_id} started {delta:.0f}s before the child",
                 "parent name matches the logged parent image" if e.parent_process_name else "parent name not logged"],
                comps, [parent.event_id, e.event_id], {"host": e.host_id}))
        elif e.parent_process_name:
            rels.append(Relationship(
                ids.new("PROCESS_PARENT"), "PROCESS_PARENT", f"name:{e.parent_process_name}", e.event_id,
                e.timestamp, e.timestamp, 0.6, "inferred",
                ["parent known by image name only; its start event is missing (incomplete endpoint telemetry)"],
                {"parent_name_only": 0.6}, [e.event_id], {"host": e.host_id}))
        elif e.parent_process_id is not None:
            rels.append(Relationship(
                ids.new("PROCESS_PARENT"), "PROCESS_PARENT", f"pid:{e.parent_process_id}", e.event_id,
                e.timestamp, e.timestamp, 0.3, "inferred",
                ["parent pid referenced but no matching start event on this host"],
                {"orphan": 0.3}, [e.event_id], {"host": e.host_id}))

    # ---- 2. aggregated network connections
    agg: Dict[tuple, dict] = {}
    for e in net_events:
        if not e.destination_ip:
            continue
        src = e.source_host or (f"ip:{e.source_ip}" if e.source_ip else None)
        dst = e.destination_host or f"ip:{e.destination_ip}"
        if not src or src == dst:
            continue
        k = (src, dst, e.destination_port, e.protocol)
        a = agg.setdefault(k, {"n": 0, "bytes": 0, "first": e.timestamp, "last": e.timestamp, "ids": []})
        a["n"] += 1
        a["bytes"] += e.bytes_out or 0
        a["last"] = e.timestamp
        a["ids"].append(e.event_id)
    for (src, dst, port, proto), a in sorted(agg.items(), key=lambda kv: (kv[1]["first"], kv[0][0], kv[0][1])):
        both = not src.startswith("ip:") and not dst.startswith("ip:")
        rels.append(Relationship(
            ids.new("NET_CONNECTION"), "NET_CONNECTION", src, dst, a["first"], a["last"],
            0.9 if both else 0.75, "observed",
            [f"{a['n']} flow record(s) from {src} to {dst} port {port}/{proto or '?'}"
             + ("" if both else " (one endpoint is not an identified host)")],
            {"flow_records": 0.9 if both else 0.75}, a["ids"],
            {"port": port, "protocol": proto, "count": a["n"], "bytes_out": a["bytes"],
             "external": dst.startswith("ip:") and not is_internal(dst[3:], cfg)}))

    # ---- 3. remote authentication relationships
    W = cfg.correlation_window_s
    for e in auth_events:
        if not e.source_ip or not e.host_id or is_loopback(e.source_ip):
            continue
        A, B = e.source_host, e.host_id
        if A == B:
            continue
        t = epoch(e.timestamp)
        comps: Dict[str, float] = {}
        reasons: List[str] = []
        ev_ids = [e.event_id]
        ports: set = set()
        if A:
            comps["source_ip_resolved"] = 0.30
            reasons.append(f"source IP {e.source_ip} resolves to host {A}")
        else:
            comps["source_ip_unresolved"] = 0.10
            reasons.append(f"source IP {e.source_ip} is not attributable to a known host")
        # network corroboration
        best = 0.0
        for dip in resolver.ips_for_host(B):
            key = (e.source_ip, dip)
            for ne in _slice(net_pair_t.get(key, []), net_pair_e.get(key, []), t - W, t + W):
                p = ne.destination_port
                ports.add(p)
                ev_ids.append(ne.event_id)
                best = max(best, 0.30 if p in cfg.admin_ports else 0.15)
        if best:
            comps["network_corroboration"] = best
            reasons.append(f"network flow {e.source_ip}->{B} on port(s) {sorted(p for p in ports if p)} within +/-{W}s")
        # identity continuity on source host (supporting only; never sufficient by itself)
        if A and e.username:
            times = user_host_t.get((e.username, A), [])
            i = bisect_left(times, t - cfg.identity_window_s)
            if i < len(times) and times[i] < t:
                comps["identity_on_source"] = 0.15
                reasons.append(f"user '{e.username}' was active on {A} in the {cfg.identity_window_s}s before the logon")
        followups: List[Event] = []
        if e.event_type == S.AUTH_SUCCESS and e.username:
            for pe in _slice(proc_t.get(B, []), proc_by_host.get(B, []), t, t + cfg.remote_exec_window_s):
                if pe.username == e.username and pe.timestamp > e.timestamp:
                    followups.append(pe)
        if followups:
            comps["followup_on_destination"] = 0.15
            reasons.append(f"{len(followups)} process start(s) by '{e.username}' on {B} within {cfg.remote_exec_window_s}s")
            art = [p for p in followups if p.process_name in cfg.remote_exec_artifacts]
            if art:
                comps["remote_exec_artifact"] = 0.20
                reasons.append("remote-execution artifact started on destination: " + ", ".join(sorted({p.process_name for p in art})))
            for pe in followups[:10]:
                is_art = pe.process_name in cfg.remote_exec_artifacts
                c2 = {"host_user_time_match": 0.35}
                if is_art:
                    c2["remote_exec_artifact"] = 0.30
                rels.append(Relationship(
                    ids.new("AUTH_SESSION_PROCESS"), "AUTH_SESSION_PROCESS", e.event_id, pe.event_id,
                    pe.timestamp, pe.timestamp, combine_noisy_or(c2), "inferred",
                    [f"process on {B} by the same user shortly after the logon (host+user+time match)"]
                    + (["process is a known remote-execution artifact"] if is_art else []),
                    c2, [e.event_id, pe.event_id], {"host": B}))
            ev_ids.extend(p.event_id for p in followups)
        kind = "REMOTE_AUTH" if e.event_type == S.AUTH_SUCCESS else "REMOTE_AUTH_FAILURE"
        rels.append(Relationship(
            ids.new(kind), kind, A or f"ip:{e.source_ip}", B, e.timestamp, e.timestamp,
            combine_noisy_or(comps), "observed" if A else "inferred", reasons, comps,
            list(dict.fromkeys(ev_ids)),
            {"user": e.username, "logon_type": e.logon_type, "source_ip": e.source_ip,
             "ports": sorted(p for p in ports if p), "outcome": e.event_outcome}))

    # ---- 4. DNS answer -> connection
    dns_agg: Dict[tuple, dict] = {}
    for d in dns_events:
        if not d.answer_ip or not d.host_id:
            continue
        key = (d.host_id, d.answer_ip)
        t = epoch(d.timestamp)
        hits = _slice(net_hostdst_t.get(key, []), net_hostdst_e.get(key, []), t, t + cfg.dns_conn_window_s)
        if hits:
            a = dns_agg.setdefault((d.host_id, d.domain, d.answer_ip),
                                   {"first": d.timestamp, "last": d.timestamp, "ids": [], "n": 0})
            a["n"] += 1
            a["last"] = d.timestamp
            if len(a["ids"]) < 40:
                a["ids"].extend([d.event_id, hits[0].event_id])
    for (host, dom, aip), a in dns_agg.items():
        rels.append(Relationship(
            ids.new("DNS_RESOLVE_CONNECT"), "DNS_RESOLVE_CONNECT", host, f"domain:{dom}", a["first"], a["last"],
            0.7, "inferred",
            [f"{host} resolved {dom} to {aip} and connected to that address within {cfg.dns_conn_window_s}s "
             f"({a['n']} lookup->connection pair(s))"],
            {"dns_then_connect": 0.7}, list(dict.fromkeys(a["ids"])), {"domain": dom, "answer_ip": aip}))

    rels.sort(key=lambda r: (r.timestamp is None, r.timestamp, r.rel_id))
    return CorrelationResult(dated, undated, by_id, rels, proc, process_events, dns_events, net_events,
                             auth_events, dict(proc_by_host), resolver, cfg)
