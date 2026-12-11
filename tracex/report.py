"""Incident report export (Markdown and JSON). Every statement is generated from analysis output."""
from __future__ import annotations

import json
from typing import List, Optional

from .util import iso, to_jsonable

LIMITATIONS = [
    "Prototype for local analysis of uploaded files; it is not connected to any SIEM and is not a production detection system.",
    "Correlation uses time windows and resolved IP-to-host mappings; clock skew, NAT and shared IPs can cause missed or wrong links (ambiguous IPs are left unresolved, never guessed).",
    "ATT&CK mapping comes from a small, versioned rule file. 'Observed' means the triggering records exist; 'inferred' means a heuristic judgement. Absence of a mapping is not evidence of absence.",
    "The next-target score is a relative risk index from an explainable weighted heuristic. It is not calibrated and is not a probability.",
    "Hosts without telemetry cannot be confirmed or excluded; they are flagged as such rather than assumed clean.",
    "Evaluation figures come from synthetic data authored with the same code that defines ground truth; they do not demonstrate real-world accuracy.",
]


def _t(x) -> str:
    return iso(x) or "n/a"


def to_markdown(result, incident_id: Optional[str] = None) -> str:
    incs = [i for i in result.incidents if incident_id in (None, i.incident_id)]
    L: List[str] = ["# TraceX SOC - Incident Report", "",
                    "> Generated automatically from the supplied telemetry. Predictions are labelled as such and "
                    "are not confirmed compromises.", ""]
    ev = result.events
    L += ["## Data overview", f"- Events analysed: **{len(ev)}** from {len(result.file_summaries)} file(s)",
          f"- Ingestion problems recorded: {len(result.ingest_errors)} (malformed rows are kept and flagged, not dropped)",
          f"- Mapping file version: `{result.mapping.get('mapping_version')}`", ""]
    for w in result.warnings:
        L.append(f"- Warning: {w}")
    if result.warnings:
        L.append("")
    if not incs:
        L += ["## Findings", "No multi-host attack evidence met the reporting thresholds.", ""]
    for inc in incs:
        hs = result.host_status
        L += [f"## {inc.incident_id} - severity {inc.severity.upper()}", inc.summary, "",
              f"- Window: {_t(inc.start)} to {_t(inc.end)}"]
        ep = inc.entry_point
        L += [f"- **Probable entry point:** {ep['host']} at {_t(ep['time'])} (confidence {ep['confidence']:.2f}) - {ep['vector']}",
              f"  - Basis: {'; '.join(ep['basis'])}", f"  - Caveat: {ep['caveat']}", "", "### Host status",
              "| Host | Status | Role | First evidence | Notes |", "|---|---|---|---|---|"]
        for h in inc.hosts:
            s = hs[h]
            L.append(f"| {h} | {s.status} | {s.role} | {_t(s.first_evidence)} | {'; '.join(s.notes[:2]) or '-'} |")
        L += ["", "### Timeline (observed vs inferred kept distinct)", "| Time (UTC) | Host | Tactic / technique | Status | Conf. | Detail |",
              "|---|---|---|---|---|---|"]
        for e in inc.timeline:
            L.append(f"| {_t(e['timestamp'])} | {e['host']} | {e['title']} | {e['status']} | {e['confidence']:.2f} | "
                     f"{str(e['detail']).replace('|', '/')[:140]} |")
        L += ["", "### ATT&CK stages"]
        for s in inc.stages:
            techs = ", ".join(f"{t['id'] or 'tactic-level'} ({t['status']})" for t in s["techniques"])
            L.append(f"- **{s['tactic']}** ({s['status']}): {techs} - hosts: {', '.join(s['hosts'])}")
        L += ["", "### Lateral movement alerts"]
        for a in result.alerts:
            if a.alert_id not in inc.alert_ids:
                continue
            L += [f"- **{a.alert_id}** {a.src_host} -> {a.dst_host} ({a.kind}, {a.outcome}) at {_t(a.timestamp)}, "
                  f"severity {a.severity}, score {a.score:.2f}, evidence {a.evidence_status}"
                  + (f", account `{a.user}`" if a.user else ""),
                  "  - Signals: " + "; ".join(f"{s['name']} (+{s['weight']})" for s in a.signals),
                  f"  - Supporting events: {', '.join(a.supporting_event_ids[:8])}" + (" ..." if len(a.supporting_event_ids) > 8 else "")]
            for g in a.telemetry_gaps:
                L.append(f"  - Telemetry gap: {g}")
        if inc.attempted_targets:
            L += ["", "### Attempted, not achieved"]
            for t in inc.attempted_targets:
                L.append(f"- {t['host']} (from {', '.join(t['from_hosts'])}) - failed logons only; no evidence of compromise")
        L += ["", "### Predicted next targets (relative risk index - NOT a probability)",
              "| Rank | Host | Index | Label | Strongest factors |", "|---|---|---|---|---|"]
        for r in inc.risk_ranking[: result.cfg.risk_top_n]:
            top = sorted(r["factors"], key=lambda f: -f["contribution"])[:2]
            L.append(f"| {r['rank']} | {r['host_id']} | {r['score']:.2f} | {r['label']} | "
                     f"{'; '.join(f['label'] + ' (' + str(f['contribution']) + ')' for f in top)} |")
        for r in inc.risk_ranking[:3]:
            for n in r["notes"]:
                L.append(f"- {r['host_id']}: {n}")
        L.append("")
    sup = result.lateral.suppressed
    L += ["## Benign / suppressed remote activity", f"{len(sup)} remote relationship(s) were evaluated and not alerted "
          f"(score below {result.cfg.alert_threshold:.2f}). Highest-scoring suppressed items:", ""]
    for s in sup[:6]:
        L.append(f"- {s.src_host} -> {s.dst_host} {('as ' + s.user) if s.user else ''}: score {s.score:.2f}, "
                 f"{s.count} record(s); signals: {', '.join(s.signals) or 'none'}")
    L += ["", "## Limitations"] + [f"- {x}" for x in LIMITATIONS]
    return "\n".join(L) + "\n"


def to_json(result, incident_id: Optional[str] = None) -> str:
    incs = [i for i in result.incidents if incident_id in (None, i.incident_id)]
    doc = dict(
        generated_from=dict(events=len(result.events), files=result.file_summaries,
                            mapping_version=result.mapping.get("mapping_version"), warnings=result.warnings),
        incidents=incs,
        hosts={h: s for h, s in result.host_status.items()},
        alerts=result.alerts, indicators=result.indicators,
        suppressed=result.lateral.suppressed,
        relationships=result.relationships,
        ingest_errors=result.ingest_errors, limitations=LIMITATIONS)
    return json.dumps(to_jsonable(doc), indent=2)
