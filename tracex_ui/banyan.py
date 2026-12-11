"""Holographic-constellation home screen for TraceX SOC.

The constellation is a self-contained HTML/SVG/canvas scene (``banyan_scene.html``, name kept for
continuity) rendered with ``components.html``. Each node is one existing page, linked to a central
investigation core (the same hub structure the tree's trunk had). A click is forwarded to the matching
native Streamlit button in app.py, so routing and page logic are unchanged. Card text is built here
from the real analysis result only (nothing is invented).
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import streamlit.components.v1 as components

SCENE = Path(__file__).with_name("banyan_scene.html")

# (label shown on the root, page key used by app.py's navigation radio)
ROOTS = [("Overview", "Overview"), ("Incidents", "Incidents"), ("Attack Graph", "Graph"),
         ("Lateral Movement", "Lateral movement"), ("Next Targets", "Next targets"), ("ATT&CK", "ATT&CK"),
         ("Events", "Events"), ("Reports", "Report"), ("Data Quality", "Data quality")]


def _t(x, n=90) -> str:
    s = "" if x is None else str(x)
    return s if len(s) <= n else s[:n - 1] + "\u2026"


def _lines(res) -> dict:
    if res is None:
        hint = [["Status", "No data loaded yet"], ["Next step", "Load the synthetic sample or upload telemetry"]]
        return {label: hint for label, _ in ROOTS}
    hs, incs, alerts = res.host_status, res.incidents, res.alerts
    count = lambda st: sum(1 for s in hs.values() if s.status == st)
    conf, prob, susp = count("confirmed"), count("probable"), count("suspected")
    hops = [a for a in alerts if a.outcome != "attempt_failed"]
    first = incs[0] if incs else None
    sev = Counter(i.severity for i in incs)
    sig = Counter(s["name"] for a in alerts for s in a.signals if s["weight"])
    ind = res.indicators
    fs = res.file_summaries
    recent = max(alerts, key=lambda a: a.timestamp) if alerts else None
    targets = [[f"#{r['rank']} {r['host_id']}", f"{r['score']:.2f} \u00b7 {r['label']}"]
               for r in (first.risk_ranking[:3] if first else [])]
    return {
        "Overview": [["Events analysed", f"{len(res.events):,}"], ["Incidents", len(incs)],
                     ["Compromised hosts", f"{conf} confirmed \u00b7 {prob} probable"]],
        "Incidents": [["Active incidents", len(incs)],
                      ["Severity", ", ".join(f"{v} {k}" for k, v in sev.items()) or "none"],
                      ["Recent alert", f"{recent.src_host} \u2192 {recent.dst_host}" if recent else "none"]],
        "Attack Graph": [["Connected entities", f"{len(first.hosts)} hosts" if first else "none"],
                         ["Attack paths", f"{len(hops)} observed or inferred hop(s)"],
                         ["Investigation status", f"{conf} confirmed \u00b7 {prob} probable \u00b7 {susp} suspected"]],
        "Lateral Movement": [["Observed movement", f"{len(hops)} hop(s), {len(alerts) - len(hops)} failed attempt(s)"],
                             ["Connected hosts", len({a.src_host for a in alerts} | {a.dst_host for a in alerts})],
                             ["Patterns", ", ".join(k for k, _ in sig.most_common(2)) or "none"]],
        "Next Targets": targets or [["Predicted targets", "none ranked"]],
        "ATT&CK": [["Tactics covered", len({i.tactic for i in ind})], ["Indicators", len(ind)],
                   ["Observed / inferred", f"{sum(1 for i in ind if i.status == 'observed')} / "
                                           f"{sum(1 for i in ind if i.status == 'inferred')}"]],
        "Events": [["Normalised events", f"{len(res.events):,}"],
                   ["Event types", len({e.event_type for e in res.events})],
                   ["Hosts", len({e.host_id for e in res.events})]],
        "Reports": [["Formats", "Markdown \u00b7 JSON"], ["Incidents covered", len(incs)],
                    ["Persistence", "SQLite on request"]],
        "Data Quality": [["Files", len(fs)], ["Flagged events", f"{sum(f.get('flagged_events', 0) for f in fs):,}"],
                         ["Ingest issues", len(res.ingest_errors)]],
    }


def render_tree(res, height: int = 780) -> None:
    lines = _lines(res)
    payload = {"hasData": res is not None,
               "roots": [{"label": label, "page": page,
                          "lines": [[_t(k, 40), _t(v)] for k, v in lines[label]]} for label, page in ROOTS]}
    # "</" is escaped so telemetry-derived text can never close the <script> element.
    data = json.dumps(payload).replace("</", "<\\/").replace("<!--", "<\\!--")
    components.html(SCENE.read_text(encoding="utf-8").replace("/*__DATA__*/null", data, 1),
                    height=height, scrolling=False)
