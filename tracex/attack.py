"""Evidence-gated MITRE ATT&CK mapping.

Detectors live in code; *which technique a behaviour maps to*, with what status and confidence,
lives in the versioned ``data/attack_mapping.json``. If evidence is insufficient the detector
simply does not fire - nothing is mapped by guesswork.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Callable, Dict, List, Optional

from . import schema as S
from .baseline import Baseline
from .config import MAPPING_PATH, Config
from .correlate import CorrelationResult
from .entities import is_internal
from .util import clamp, epoch

TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
                "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]


@dataclass
class Indicator:
    indicator_id: str
    rule_id: str
    host_id: str
    timestamp: Optional[datetime]
    tactic: str
    tactic_id: str
    technique_id: Optional[str]
    technique_name: str
    status: str                      # observed | inferred
    confidence: float
    compromise_signal: bool
    event_ids: List[str]
    explanation: str
    rationale: str = ""
    limitations: str = ""
    username: Optional[str] = None
    alert_id: Optional[str] = None   # set when derived from a lateral-movement alert
    details: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- mapping file
def load_mapping(path: Optional[Path] = None) -> dict:
    p = Path(path) if path else MAPPING_PATH
    m = json.loads(p.read_text(encoding="utf-8"))
    errs = validate_mapping(m)
    if errs:
        raise ValueError("Invalid ATT&CK mapping file: " + "; ".join(errs))
    return m


def validate_mapping(m: dict) -> List[str]:
    errs = []
    known_detectors = set(DETECTORS) | {"alert_ports", "alert_generic"}
    for k in ("mapping_version", "tactics", "rules"):
        if k not in m:
            errs.append(f"missing key '{k}'")
    for r in m.get("rules", []):
        for k in ("rule_id", "detector", "tactic", "technique_id", "status", "confidence"):
            if k not in r:
                errs.append(f"rule {r.get('rule_id', '?')} missing '{k}'")
        if r.get("detector") not in DETECTORS and r.get("detector") not in ("alert_ports", "alert_generic"):
            errs.append(f"rule {r.get('rule_id', '?')} uses unknown detector {r.get('detector')!r}")
        if r.get("status") not in ("observed", "inferred"):
            errs.append(f"rule {r.get('rule_id', '?')} has invalid status")
        if r.get("tactic") not in m.get("tactics", {}):
            errs.append(f"rule {r.get('rule_id', '?')} uses unknown tactic")
        if r.get("detector") not in known_detectors:
            errs.append(f"rule {r.get('rule_id', '?')} uses unknown detector '{r.get('detector')}'")
    return errs


# --------------------------------------------------------------------------- detectors
# Each detector returns hits: dict(host, timestamp, event_ids, explanation, delta, username, details)
def _office_chain(ctx: CorrelationResult, e, office: set, depth: int = 3):
    anc = ctx.proc.ancestors(e, depth)
    for i, a in enumerate(anc):
        if a.process_name in office:
            return anc, i
    if not anc and e.parent_process_name in office:
        return anc, -1
    return anc, None


def det_office_spawns_interpreter(ctx, p, cfg, base):
    office, interp, hits = set(p["office"]), set(p["interpreters"]), []
    for e in ctx.process_events:
        if e.process_name not in interp:
            continue
        anc, i = _office_chain(ctx, e, office)
        if i is None:
            continue
        chain = anc[: i + 1] if i >= 0 else []
        parent = chain[-1].process_name if chain else e.parent_process_name
        hits.append(dict(host=e.host_id, timestamp=e.timestamp, delta=0.0, username=e.username,
                         event_ids=[e.event_id] + [a.event_id for a in chain],
                         explanation=f"{e.process_name} (pid {e.process_id}) on {e.host_id} was started by "
                                     f"{parent}"
                                     + (f" ({len(chain)} ancestor event(s) resolved)" if chain else
                                        " (parent known by name only)") + f" as user '{e.username}'.",
                         details={"process": e.process_name}))
    return hits


def det_mail_office_interpreter(ctx, p, cfg, base):
    office, mail, interp, hits = set(p["office"]), set(p["mail_clients"]), set(p["interpreters"]), []
    for e in ctx.process_events:
        if e.process_name not in interp:
            continue
        anc = ctx.proc.ancestors(e, 4)
        names = [a.process_name for a in anc]
        oi = next((i for i, n in enumerate(names) if n in office), None)
        if oi is None:
            continue
        mi = next((i for i, n in enumerate(names) if n in mail and i > oi), None)
        if mi is None:
            continue
        hits.append(dict(host=e.host_id, timestamp=anc[mi].timestamp, delta=0.0, username=e.username,
                         event_ids=[e.event_id] + [a.event_id for a in anc[: mi + 1]],
                         explanation=f"Process chain {' -> '.join(reversed(names[: mi + 1]))} -> {e.process_name} "
                                     f"on {e.host_id} is consistent with an e-mailed document launching a script "
                                     f"interpreter. No e-mail telemetry confirms delivery (inferred).",
                         details={"chain": list(reversed(names[: mi + 1]))}))
    return hits


def det_periodic_rare_domain(ctx, p, cfg, base):
    by_hd: Dict[tuple, list] = defaultdict(list)
    hosts_by_domain: Dict[str, set] = defaultdict(set)
    for e in ctx.dns_events:
        if e.domain and e.host_id:
            by_hd[(e.host_id, e.domain)].append(e)
            hosts_by_domain[e.domain].add(e.host_id)
    hits = []
    for (host, dom), evs in by_hd.items():
        if len(hosts_by_domain[dom]) > cfg.rare_domain_max_hosts or len(evs) < cfg.beacon_min_events:
            continue
        ts = [epoch(e.timestamp) for e in evs]
        iv = [b - a for a, b in zip(ts, ts[1:]) if b > a]
        if len(iv) < cfg.beacon_min_events - 1:
            continue
        med = median(iv)
        if med <= 0:
            continue
        rcv = 1.4826 * median([abs(x - med) for x in iv]) / med   # robust to dropped beacons
        if rcv > cfg.beacon_max_cv:
            continue
        novel = base.is_novel(("domain", dom))
        if novel is False:
            continue   # periodic but present throughout the baseline -> treated as benign service
        note = ("first seen after the baseline window" if novel else
                "baseline too short to judge novelty (confidence reduced)")
        hits.append(dict(host=host, timestamp=evs[0].timestamp, delta=0.15 if novel else -0.15,
                         username=None, event_ids=[e.event_id for e in evs],
                         explanation=f"{host} queried '{dom}' {len(evs)} times at ~{med:.0f}s intervals "
                                     f"(robust CV {rcv:.2f}); no other host queried it; {note}.",
                         details={"domain": dom, "interval_s": med, "queries": len(evs),
                                  "answer_ips": sorted({e.answer_ip for e in evs if e.answer_ip})}))
    return hits


def det_credential_dump_tool(ctx, p, cfg, base):
    tools, needles, hits = set(p["tools"]), [s.lower() for s in p["cmd_contains"]], []
    for e in ctx.process_events:
        if e.process_name in tools and e.command_line and all(n in e.command_line.lower() for n in needles):
            hits.append(dict(host=e.host_id, timestamp=e.timestamp, delta=0.0, username=e.username,
                             event_ids=[e.event_id],
                             explanation=f"{e.process_name} ran on {e.host_id} as '{e.username}' targeting "
                                         f"{', '.join(needles)} (command line: {e.command_line}).",
                             details={"command_line": e.command_line}))
    return hits


def det_remote_service_exec(ctx, p, cfg, base):
    arts, hits = set(p["artifacts"]), []
    for e in ctx.process_events:
        if e.process_name in arts:
            parent_ok = e.parent_process_name == "services.exe"
            hits.append(dict(host=e.host_id, timestamp=e.timestamp, delta=0.10 if parent_ok else -0.10,
                             username=e.username, event_ids=[e.event_id],
                             explanation=f"{e.process_name} started on {e.host_id}"
                                         + (" under services.exe" if parent_ok else " (parent not confirmed)")
                                         + f" in the context of '{e.username}'.",
                             details={"process": e.process_name}))
    return hits


def det_archive_staging(ctx, p, cfg, base):
    arch, hits = set(p["archivers"]), []
    for e in ctx.process_events:
        if e.process_name not in arch or not e.command_line:
            continue
        if not re.search(r"(^|\s)a(\s|$)", e.command_line):
            continue
        novel = base.is_novel(("proc", e.host_id, e.process_name))
        if p.get("novel_on_host", True) and novel is False:
            continue
        hits.append(dict(host=e.host_id, timestamp=e.timestamp, delta=0.0 if novel else -0.15,
                         username=e.username, event_ids=[e.event_id],
                         explanation=f"{e.process_name} created an archive on {e.host_id} as '{e.username}' "
                                     f"({e.command_line}); "
                                     + ("not seen on this host during the baseline window."
                                        if novel else "baseline too short to judge novelty (confidence reduced).")
                                     ,
                         details={"command_line": e.command_line}))
    return hits


def det_failed_auth_burst(ctx, p, cfg, base):
    groups: Dict[tuple, list] = defaultdict(list)
    for e in ctx.auth_events:
        if e.event_type == "auth_failure" and e.host_id and e.username:
            groups[(e.host_id, e.username, e.source_ip)].append(e)
    hits = []
    for (host, user, sip), evs in groups.items():
        cluster = [evs[0]]
        clusters = []
        for a, b in zip(evs, evs[1:]):
            if (b.timestamp - a.timestamp).total_seconds() <= cfg.failed_burst_window_s:
                cluster.append(b)
            else:
                clusters.append(cluster)
                cluster = [b]
        clusters.append(cluster)
        for c in clusters:
            if len(c) >= cfg.failed_burst_min:
                hits.append(dict(host=host, timestamp=c[0].timestamp, delta=0.0, username=user,
                                 event_ids=[e.event_id for e in c],
                                 explanation=f"{len(c)} failed logons for '{user}' on {host}"
                                             + (f" from {sip}" if sip else "") + f" within "
                                             f"{int((c[-1].timestamp - c[0].timestamp).total_seconds())}s.",
                                 details={"count": len(c), "source_ip": sip}))
    return hits


def det_large_external_transfer(ctx, p, cfg, base):
    hits = []
    linked = {}   # (host, destination ip) -> DNS/connection event ids from DNS_RESOLVE_CONNECT relationships
    for r in ctx.rels("DNS_RESOLVE_CONNECT"):
        linked.setdefault((r.src, r.attrs.get("answer_ip")), []).extend(r.event_ids)
    for e in ctx.net_events:
        if (e.bytes_out or 0) >= cfg.large_transfer_bytes and e.destination_ip and not is_internal(e.destination_ip, cfg):
            dns_ids = [i for i in linked.get((e.host_id, e.destination_ip), [])
                       if ctx.by_id[i].event_type == S.DNS_QUERY and ctx.by_id[i].timestamp <= e.timestamp]
            hits.append(dict(host=e.host_id, timestamp=e.timestamp, delta=0.0, username=e.username,
                             event_ids=[e.event_id] + dns_ids[-2:],
                             explanation=f"{e.host_id} sent {e.bytes_out / 1e6:.0f} MB to non-internal address "
                                         f"{e.destination_ip}:{e.destination_port}. Volume alone does not identify "
                                         f"the exfiltration technique.",
                             details={"destination_ip": e.destination_ip, "bytes_out": e.bytes_out}))
    return hits


DETECTORS: Dict[str, Callable] = {
    "office_spawns_interpreter": det_office_spawns_interpreter,
    "mail_office_interpreter": det_mail_office_interpreter,
    "periodic_rare_domain": det_periodic_rare_domain,
    "credential_dump_tool": det_credential_dump_tool,
    "remote_service_exec": det_remote_service_exec,
    "archive_staging": det_archive_staging,
    "failed_auth_burst": det_failed_auth_burst,
    "large_external_transfer": det_large_external_transfer,
}


def _make_indicator(rule: dict, mapping: dict, host, ts, conf, ev_ids, expl, user, status=None, alert_id=None, details=None):
    return Indicator(
        indicator_id="", rule_id=rule["rule_id"], host_id=host, timestamp=ts, tactic=rule["tactic"],
        tactic_id=mapping["tactics"].get(rule["tactic"], ""), technique_id=rule.get("technique_id"),
        technique_name=rule.get("technique_name", ""), status=status or rule["status"],
        confidence=round(clamp(conf), 2), compromise_signal=bool(rule.get("compromise_signal")),
        event_ids=list(dict.fromkeys(ev_ids)), explanation=expl, rationale=rule.get("rationale", ""),
        limitations=rule.get("limitations", ""), username=user, alert_id=alert_id,
        details=dict(details or {}, **({"attempt_only": True} if rule.get("attempt_only") else {})))


def run_detectors(ctx: CorrelationResult, mapping: dict, cfg: Config, base: Baseline) -> List[Indicator]:
    out: List[Indicator] = []
    for rule in mapping["rules"]:
        fn = DETECTORS.get(rule["detector"])
        if fn is None:
            continue     # alert-derived rules are handled by map_alerts
        for h in fn(ctx, rule.get("params", {}), cfg, base):
            out.append(_make_indicator(rule, mapping, h["host"], h["timestamp"], rule["confidence"] + h["delta"],
                                       h["event_ids"], h["explanation"], h.get("username"),
                                       details=h.get("details")))
    return out


def map_alerts(alerts: list, mapping: dict) -> List[Indicator]:
    """Map lateral-movement alerts to technique indicators. Failed attempts are not mapped here
    (they are covered by the failed-authentication rule)."""
    port_rules = [r for r in mapping["rules"] if r["detector"] == "alert_ports"]
    generic = next((r for r in mapping["rules"] if r["detector"] == "alert_generic"), None)
    out = []
    for a in alerts:
        if a.outcome == "attempt_failed":
            continue
        rule = None
        for r in port_rules:
            ports = set(r["params"].get("ports", []))
            ltypes = set(r["params"].get("logon_types", []))
            if (ports & set(a.ports)) or (a.logon_type is not None and a.logon_type in ltypes):
                rule = r
                break
        rule = rule or generic
        if rule is None:
            continue
        status = rule["status"] if a.evidence_status == "observed" else "inferred"
        expl = (f"Lateral movement {a.src_host} -> {a.dst_host}"
                + (f" on port(s) {sorted(a.ports)}" if a.ports else "") + f" (alert {a.alert_id}, score {a.score:.2f}).")
        out.append(_make_indicator(rule, mapping, a.dst_host, a.timestamp, rule["confidence"] * a.score,
                                   a.supporting_event_ids, expl, a.user, status=status, alert_id=a.alert_id))
    return out
