"""TraceX SOC - redesigned dashboard (bento / Apple-style layout).

Launch with:  streamlit run app.py

The previous dashboard is preserved as ``app_legacy.py``; both use the same tracex/ library.
Design notes
* Persistent vertical section navigation in the sidebar (no crowded 9-tab strip).
* Overview is a bento grid; other sections use card grids built from the same components.
* Scroll-triggered reveal uses CSS scroll-driven animations (animation-timeline: view()) where the
  browser supports them and falls back to a staggered fade-up on load elsewhere.
* Everything that comes from telemetry is passed through html.escape() before it is placed in HTML.
"""
from __future__ import annotations

import html
import json
import tempfile
from collections import Counter
from pathlib import Path
from zoneinfo import ZoneInfo

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from tracex import report, storage
from tracex.attack import TACTIC_ORDER
from tracex.config import SAMPLE_DIR, Config
from tracex.graph import build_graph, graph_summary, render_html
from tracex.pipeline import analyze_directory, analyze_files
from tracex.risk import DISCLAIMER
from tracex.synthetic import generate as generate_scenario
from tracex.util import iso
from tracex_ui import ROOTS, hud, render_tree
from tracex_ui.fx import render_fx
from tracex_ui.theme import TACTIC_COLORS as _TACTIC_RAMP, graph_theme, recolor, style_chart, theme_css

st.set_page_config(page_title="TraceX SOC", page_icon="\U0001F6F0", layout="wide",
                   initial_sidebar_state="collapsed")

PAGES = ["Overview", "Incidents", "Graph", "Lateral movement", "Next targets", "ATT&CK", "Events", "Report",
         "Data quality"]
SEV_COLOR = {"critical": "#ff5d73", "high": "#ff9f5a", "medium": "#e8c46a", "low": "#5fe3d0", "info": "#94a3b8"}
STATUS_COLOR = {"confirmed": "#ff5d73", "probable": "#ff9f5a", "suspected": "#e8c46a", "no_evidence": "#64748b",
                "observed": "#5fe3d0", "inferred": "#e8c46a", "success": "#ff5d73", "attempt_failed": "#94a3b8"}
STATUS_ORDER = {"confirmed": 0, "probable": 1, "suspected": 2, "no_evidence": 3}
TACTIC_PALETTE = _TACTIC_RAMP
TACTIC_COLORS = {t: TACTIC_PALETTE[i % len(TACTIC_PALETTE)] for i, t in enumerate(TACTIC_ORDER)}

# --------------------------------------------------------------------------- theme
# All styling lives in tracex_ui/style.css (tokens, atmosphere, layout primitives, widgets, console);
# tracex_ui/theme.py holds the palette data and the chart / graph re-skinning helpers.


# --------------------------------------------------------------------------- html helpers
def E(x) -> str:
    """Escape anything that came from telemetry before it goes into HTML."""
    return html.escape("" if x is None else str(x), quote=True)


def show(markup: str) -> None:
    markup = recolor(markup)  # legacy semantic colours -> the current palette (tracex_ui/theme.py)
    # Collapsing whitespace keeps the markup a single HTML block (blank lines / 4-space indents would
    # otherwise switch Streamlit's markdown parser into code-block mode).
    st.markdown(" ".join(markup.split()), unsafe_allow_html=True)


def pill(text, color) -> str:
    return f'<span class="pill" style="--c:{color}"><i class="dot"></i>{E(text)}</span>'


def meter(frac, color="#a8bd91") -> str:
    w = max(0.0, min(1.0, float(frac or 0))) * 100
    return f'<div class="meter" style="--c:{color}"><i style="width:{w:.0f}%"></i></div>'


def card(inner: str, cls: str = "s4", i: int = 0) -> str:
    return f'<div class="card b {cls} reveal" style="--i:{min(i, 6)}">{inner}</div>'


def kpi(label, value, sub="", color="#f5f5f7", cls="s3", i=0) -> str:
    return card(f'<div class="eyebrow">{E(label)}</div><div class="big" style="color:{color}">{E(value)}</div>'
                f'<div class="mut">{E(sub)}</div>', cls, i)


def bento(*cards: str) -> None:
    show('<div class="bento">' + "".join(cards) + "</div>")


def head(title: str, sub: str = "") -> None:
    show(f'<div class="reveal"><div class="ph">{E(title)}</div><div class="mut" style="margin-bottom:14px">{E(sub)}</div></div>')


def table(df: pd.DataFrame, height=None) -> None:
    """st.dataframe across Streamlit versions (use_container_width is deprecated in newer releases)."""
    kw = {"hide_index": True}
    if height:
        kw["height"] = height
    try:
        st.dataframe(df, width="stretch", **kw)
    except Exception:
        st.dataframe(df, use_container_width=True, **kw)


def chart(c) -> None:
    try:
        c = style_chart(c)
    except Exception:
        pass
    try:
        st.altair_chart(c, width="stretch")
    except Exception:
        st.altair_chart(c, use_container_width=True)


# --------------------------------------------------------------------------- analysis (cached)
@st.cache_resource(show_spinner="Analysing telemetry...", max_entries=8)
def _analyse(kind: str, files: tuple, assets, cfg_json: str):
    cfg = Config.from_dict(json.loads(cfg_json))
    if kind == "sample":
        return analyze_directory(SAMPLE_DIR, cfg)
    if kind == "synthetic":      # files = (seed, telemetry_loss, benign_scale); a fresh, reproducible fictional scenario
        seed, loss, scale = files
        with tempfile.TemporaryDirectory() as tmp:
            generate_scenario(seed=int(seed), telemetry_loss=float(loss), benign_scale=float(scale), out_dir=Path(tmp))
            return analyze_directory(Path(tmp), cfg)
    return analyze_files(list(files), assets, cfg)


def _valid_tz(name: str, label: str) -> str:
    try:
        ZoneInfo(name)
        return name
    except Exception:
        st.error(f"Unknown time zone '{name}' for {label}; using UTC.")
        return "UTC"


# --------------------------------------------------------------------------- constellation home (node navigation)
# --------------------------------------------------------------------------- HUD shell
# Main HUD = the constellation (navigation + live figures). Side HUD = tracex_ui.hud (data source, conditions,
# execution), opened by selecting a node. Results of the active feature render below, in the existing pages.
FEATURE_LABEL = {page: label for label, page in ROOTS}      # page key -> label shown on the node
PAGE_FN: dict = {}                                            # filled after the page functions are defined


def _shortcuts(S: dict) -> None:
    """Native buttons: the constellation forwards node clicks to these, and they stay a keyboard /
    screen-reader / no-animation way to select every feature."""
    with st.container(key="hud_shortcuts"):
        for col, (label, page) in zip(st.columns(len(ROOTS), gap="small"), ROOTS):
            col.button(label, key=f"root_{page}", on_click=hud.select, args=(page,),
                       type="primary" if page == S["active"] else "secondary")
    if not S["open"]:
        st.button("Open console", key="hud_reopen", on_click=hud.open_console)


def _run_analysis(S: dict):
    """Analyse the *applied* source with the *applied* settings (what the last Run committed)."""
    inputs = S["applied_inputs"]
    if inputs is None:
        return None
    kind, files, assets = inputs
    try:
        with st.spinner("Analysing telemetry..."):
            res = _analyse(kind, files, assets, json.dumps(S["applied_cfg"], sort_keys=True, default=list))
    except Exception as exc:  # surface the problem in the console instead of a stack trace
        S["status"], S["applied_inputs"] = ("err", f"Analysis failed: {exc}"), None   # don't retry on every rerun
        return None
    if S["status"] and S["status"][0] == "run":
        S["status"] = ("ok", f"Done: {len(res.events):,} events, {len(res.incidents)} incident(s), "
                             f"{len(res.alerts)} lateral alert(s).")
    return res


# (The old sidebar form is gone: its controls now live in the contextual side HUD, tracex_ui/hud.py.)
# --------------------------------------------------------------------------- shell
def header(res, page: str) -> None:
    right = ""
    if res is not None:
        right = (pill(page, "#e0ad58")
                 + pill(st.session_state.get("source", "data loaded"), "#a8bd91")
                 + pill(f"{len(res.events):,} events", "#b5ad9e"))
    show(f'<div class="brand reveal"><div class="logo">T</div><div><div class="bt">TraceX <span>SOC</span></div>'
         f'<div class="mut">Multi-stage attack reconstruction and lateral-movement forecasting</div></div>'
         f'<div class="grow"></div><div class="brand-meta">{right}</div></div>')


# --------------------------------------------------------------------------- pages
def incident_card(inc, cls: str, i: int) -> str:
    ep = inc.entry_point
    att = "".join(f'<span class="chip">{E(t["host"])}</span>' for t in inc.attempted_targets)
    att_html = (f'<div class="eyebrow" style="margin-top:14px">Attempted, not achieved</div><div style="margin-top:6px">{att}</div>'
                if att else "")
    return card(
        f'<div class="row"><div class="eyebrow">Incident</div>{pill(inc.severity.upper(), SEV_COLOR.get(inc.severity, "#8e8e93"))}</div>'
        f'<div class="h">{E(inc.incident_id)} &middot; {len(inc.hosts)} hosts</div><div class="mut">{E(inc.summary)}</div>'
        f'<div class="ep"><div><div class="eyebrow">Probable entry point</div><div class="epv">{E(ep["host"])}</div>'
        f'<div class="mut">{E(iso(ep["time"]))}</div></div><div style="flex:1"><div class="mut">{E(ep["vector"])}'
        f' &middot; confidence {ep["confidence"]:.0%}</div>{meter(ep["confidence"])}</div></div>'
        f'<div class="fine">{E(ep["caveat"])}</div>{att_html}', cls, i)


def page_overview(res) -> None:
    hs = res.host_status
    conf = sum(1 for s in hs.values() if s.status == "confirmed")
    prob = sum(1 for s in hs.values() if s.status == "probable")
    n_alert = sum(1 for a in res.alerts if a.outcome != "attempt_failed")
    n_fail = len(res.alerts) - n_alert
    head("Overview", "Everything that matters, at a glance.")
    bento(kpi("Events analysed", f"{len(res.events):,}", f"from {len(res.file_summaries)} file(s)", i=0),
          kpi("Incidents", len(res.incidents), "multi-host attack chains", "#ff9f0a" if res.incidents else "#30d158", i=1),
          kpi("Lateral alerts", n_alert, f"plus {n_fail} failed-logon attempt(s)", i=2),
          kpi("Compromised hosts", conf + prob, f"{conf} confirmed \u00B7 {prob} probable",
              "#ff453a" if conf else ("#ff9f0a" if prob else "#30d158"), i=3))
    if res.warnings:
        notes = "".join(f'<div class="note">{E(w)}</div>' for w in res.warnings)
        bento(card('<div class="eyebrow">Heads-up</div>' + notes, "s12"))

    hosts_html = "".join(
        f'<div class="host" style="--c:{STATUS_COLOR[s.status]}"><b>{E(h)}</b>'
        f'<small>{E(s.role)} &middot; {E(s.status.replace("_", " "))}</small>'
        f'{"" if s.has_telemetry else "<span class=nt>no telemetry</span>"}</div>'
        for h, s in sorted(hs.items(), key=lambda kv: (STATUS_ORDER[kv[1].status], kv[0])))
    hosts_card = card(f'<div class="eyebrow">Host status</div><div class="hosts">{hosts_html}</div>', "s4", 1)

    if res.incidents:
        first = res.incidents[0]
        row2 = [incident_card(first, "s8", 0), hosts_card] + [incident_card(x, "s12", 2 + n)
                                                              for n, x in enumerate(res.incidents[1:])]
    else:
        row2 = [card('<div class="eyebrow">Incidents</div><div class="h">No multi-host attack evidence</div>'
                     '<div class="mut">Nothing met the thresholds. Benign remote activity is listed under Lateral movement.</div>',
                     "s8", 0), hosts_card]
    bento(*row2)

    first = res.incidents[0] if res.incidents else None
    rows = ""
    if first and first.risk_ranking:
        rows = "".join(f'<div class="rk"><div class="rn">{r["rank"]}</div><div style="flex:1"><div class="rt">'
                       f'<b>{E(r["host_id"])}</b><span>{r["score"]:.2f}</span></div>{meter(r["score"], "#e0ad58")}</div></div>'
                       for r in first.risk_ranking[:3])
    targets = card('<div class="eyebrow">Likely next targets</div>' + (rows or '<div class="mut" style="margin-top:8px">No ranked candidates.</div>')
                   + '<div class="fine">Relative index, not a probability.</div>', "s4", 0)
    chips = ""
    if first:
        for s in first.stages:
            chips += (f'<span class="chip" style="border-style:{"dashed" if s["status"] == "inferred" else "solid"}">'
                      f'<i class="dot" style="--c:{TACTIC_COLORS.get(s["tactic"], "#a8bd91")}"></i>{E(s["tactic"])}</span>')
    stages = card('<div class="eyebrow">ATT&amp;CK stages</div><div style="margin-top:10px">' + (chips or '<span class="mut">None</span>')
                  + '</div><div class="fine">Dashed outline = inferred, solid = observed.</div>', "s4", 1)
    flagged = sum(f.get("flagged_events", 0) for f in res.file_summaries)
    no_tel = "".join(f'<span class="chip">{E(h)}</span>' for h in sorted(h for h, s in hs.items() if not s.has_telemetry))
    quality = card(f'<div class="eyebrow">Telemetry quality</div><div class="h">{flagged} flagged &middot; {len(res.ingest_errors)} issue(s)</div>'
                   f'<div class="mut">Records are kept and flagged, never dropped.</div>'
                   + (f'<div class="eyebrow" style="margin-top:14px">Silent hosts</div><div style="margin-top:6px">{no_tel}</div>' if no_tel else ""),
                   "s4", 2)
    bento(targets, stages, quality)

    sup = res.lateral.suppressed[:4]
    if sup:
        items = "".join(f'<span class="chip">{E(s.src_host)} \u2192 {E(s.dst_host)}{(" as " + E(s.user)) if s.user else ""}'
                        f' <b>{s.score:.2f}</b></span>' for s in sup)
        bento(card(f'<div class="eyebrow">Quietly handled</div><div class="mut" style="margin:6px 0 10px">'
                   f'{len(res.lateral.suppressed)} remote relationship(s) scored below the alert threshold and were not alerted.</div>{items}', "s12"))


def tl_item(e: dict, i: int) -> str:
    c = TACTIC_COLORS.get(e["tactic"], "#a8bd91")
    inferred = e["status"] == "inferred"
    detail = str(e["detail"] or "")
    if len(detail) > 280:
        detail = detail[:277] + "..."
    ids = [E(x) for x in e["event_ids"][:12]]
    ev = ""
    if ids:
        more = " ..." if len(e["event_ids"]) > len(ids) else ""
        ev = (f'<details class="ev"><summary>Evidence &middot; {len(e["event_ids"])} event(s)</summary>'
              f'<div class="mono">{", ".join(ids)}{more}</div></details>')
    return (f'<div class="tl-i reveal{" inf" if inferred else ""}" style="--c:{c};--i:{min(i, 5)}">'
            f'<div class="tl-top"><span class="mono">{E(iso(e["timestamp"]))}</span><span class="chip" style="margin:0">{E(e["host"])}</span>'
            f'{pill(e["status"], STATUS_COLOR.get(e["status"], c))}<span class="mut">{e["confidence"]:.0%}</span></div>'
            f'<div class="tl-t">{E(e["title"])}</div><div class="mut">{E(detail)}</div>{ev}</div>')


def page_incidents(res) -> None:
    head("Incidents", "Reconstructed timeline and ATT&CK stages per incident.")
    if not res.incidents:
        bento(card('<div class="h">No incident timeline to show</div><div class="mut">No multi-host attack evidence met the thresholds.</div>', "s12"))
        return
    for inc in res.incidents:
        bento(incident_card(inc, "s12", 0))
        left, right = st.columns([3, 2], gap="medium")
        with left:
            show('<div class="eyebrow" style="margin:0 0 10px 4px">Timeline &middot; dashed = inferred</div><div class="tl">'
                 + "".join(tl_item(e, n) for n, e in enumerate(inc.timeline)) + "</div>")
        with right:
            st_html = ""
            for s in inc.stages:
                c = TACTIC_COLORS.get(s["tactic"], "#a8bd91")
                techs = ", ".join(E(t["id"] or "tactic-level") for t in s["techniques"])
                st_html += (f'<div class="stage{" inf" if s["status"] == "inferred" else ""}" style="--c:{c}"><b>{E(s["tactic"])}</b>'
                            f'<span class="mut">{techs} &middot; {E(", ".join(s["hosts"]))}</span></div>')
            bento(card('<div class="eyebrow">ATT&amp;CK stages</div><div style="margin-top:8px">' + st_html + "</div>", "s12"))
            try:
                import altair as alt
                cdf = pd.DataFrame([dict(time=e["timestamp"], host=e["host"], tactic=e["tactic"], status=e["status"])
                                    for e in inc.timeline])
                chart(alt.Chart(cdf).mark_circle(size=130).encode(
                    x="time:T", y=alt.Y("host:N", sort=None), color="tactic:N", shape="status:N",
                    tooltip=["time", "host", "tactic", "status"]).properties(height=240))
            except Exception:
                st.caption("(altair not available - timeline list only)")


def _dark_graph(src: str) -> str:
    return graph_theme(src)  # palette + dark surfaces live in tracex_ui/theme.py


def page_graph(res) -> None:
    head("Attack graph", "Click a host or edge to see the evidence behind it.")
    if not res.incidents:
        bento(card('<div class="h">No incident graph to show</div>', "s12"))
        return
    c = st.columns(3)
    pick = c[0].selectbox("Incident", [i.incident_id for i in res.incidents])
    comms = c[1].checkbox("Show ordinary communication", True)
    preds = c[2].checkbox("Show predicted next targets", True)
    inc = next(i for i in res.incidents if i.incident_id == pick)
    G = build_graph(res, inc, include_comms=comms, include_predictions=preds)
    summ = "".join(f'<span class="chip">{E(k.replace("_", " "))} <b>{v}</b></span>' for k, v in graph_summary(G).items())
    show(f'<div class="mut" style="margin:4px 0 10px">{summ}Predicted edges are not observed events.</div>')
    components.html(_dark_graph(render_html(
        G, 640, allow_cdn_fallback=res.cfg.allow_cdn_fallback)), height=660, scrolling=False)


def alert_card(a, i: int) -> str:
    c = SEV_COLOR.get(a.severity, "#8e8e93")
    chips = "".join(f'<span class="chip">{E(s["name"])} <b>+{s["weight"]:.2f}</b></span>' for s in a.signals if s["weight"])
    gaps = "".join(f'<div class="note">{E(g)}</div>' for g in a.telemetry_gaps)
    rows = "".join(f'<tr><td>{E(s["name"])}</td><td>+{s["weight"]:.2f}</td><td>{E(s.get("detail", ""))}</td></tr>' for s in a.signals)
    ids = ", ".join(E(x) for x in a.supporting_event_ids[:30])
    user = f' as <b>{E(a.user)}</b>' if a.user else ""
    return card(
        f'<div class="row"><div><div class="eyebrow">{E(a.alert_id)} &middot; {E(a.kind.replace("_", " "))}</div>'
        f'<div class="arrow" style="margin-top:6px">{E(a.src_host)} <i>\u2192</i> {E(a.dst_host)}</div>'
        f'<div class="mut" style="margin-top:4px">{E(iso(a.timestamp))}{user}</div></div>'
        f'<div class="ring" style="--p:{a.score * 100:.0f};--c:{c}" data-v="{a.score:.2f}"></div></div>'
        f'<div style="margin:12px 0 8px">{pill(a.severity, c)} {pill(a.outcome.replace("_", " "), STATUS_COLOR.get(a.outcome, "#8e8e93"))} '
        f'{pill(a.evidence_status, STATUS_COLOR.get(a.evidence_status, "#8e8e93"))}</div>'
        f'<div style="margin-bottom:6px">{chips}</div>{gaps}'
        f'<details class="ev"><summary>Why this alerted</summary><div class="mut" style="margin-bottom:8px">{E(a.explanation)}</div>'
        f'<table class="tbl"><tr><th>Signal</th><th>Weight</th><th>Detail</th></tr>{rows}</table>'
        f'<div class="fine">ports {E(a.ports or "-")} &middot; logon type {E(a.logon_type if a.logon_type is not None else "-")} '
        f'&middot; {a.event_count} record(s)</div><div class="mono" style="margin-top:8px">{ids}</div></details>', "s6", i)


def page_lateral(res) -> None:
    head("Lateral movement", "Scored hops, with the reasoning shown. Failed logons are attempts, not compromise.")
    outcomes = st.multiselect("Outcome", ["success", "inferred", "attempt_failed"],
                              default=["success", "inferred", "attempt_failed"])
    shown = [a for a in res.alerts if a.outcome in outcomes]
    if shown:
        bento(*[alert_card(a, n) for n, a in enumerate(shown)])
    else:
        bento(card('<div class="h">No lateral-movement alerts</div>', "s12"))
    head("Evaluated and suppressed", f"Remote relationships below the {res.cfg.alert_threshold:.2f} alert threshold, shown for transparency.")
    if res.lateral.suppressed:
        table(pd.DataFrame([dict(src=s.src_host, dst=s.dst_host, user=s.user, score=round(s.score, 2), records=s.count,
                                 signals=", ".join(s.signals), first=iso(s.first), last=iso(s.last))
                            for s in res.lateral.suppressed]))
    else:
        st.caption("Nothing was suppressed.")


def target_card(r: dict, i: int) -> str:
    rows = "".join(
        f'<tr><td>{E(f["label"])}{"" if f["available"] else " (n/a)"}</td><td>{f["weight"]}</td><td>{f["value"]}</td>'
        f'<td style="min-width:90px">{meter(f["contribution"] / max(r["score"], 0.01), "#e0ad58")}</td><td>{E(f["detail"])}</td></tr>'
        for f in r["factors"])
    notes = "".join(f'<div class="note">{E(n)}</div>' for n in r["notes"])
    crit = f' &middot; criticality {E(r["criticality"])}/5' if r["criticality"] is not None else ""
    return card(
        f'<div class="row"><div style="display:flex;gap:12px;align-items:center"><div class="rn">{r["rank"]}</div><div>'
        f'<div class="arrow">{E(r["host_id"])}</div><div class="mut">{E(r["role"])}{crit}</div></div></div>'
        f'<div class="ring" style="--p:{r["score"] * 100:.0f};--c:#e0ad58" data-v="{r["score"]:.2f}"></div></div>'
        f'<div style="margin:10px 0">{pill(r["label"], "#e0ad58")}</div>{notes}'
        f'<details class="ev"><summary>Factor breakdown</summary><table class="tbl"><tr><th>Factor</th><th>Wt</th><th>Value</th>'
        f'<th>Share</th><th>Detail</th></tr>{rows}</table></details>', "s6", i)


def page_targets(res) -> None:
    head("Next targets", "Where the attacker could plausibly go next.")
    show(f'<div class="note">{E(DISCLAIMER)}</div>')
    if not res.incidents:
        bento(card('<div class="h">No incident, so no ranking</div>', "s12"))
        return
    for inc in res.incidents:
        show(f'<div class="eyebrow" style="margin:14px 0 8px 4px">{E(inc.incident_id)}</div>')
        top = inc.risk_ranking[:res.cfg.risk_top_n]
        if top:
            bento(*[target_card(r, n) for n, r in enumerate(top)])
        else:
            bento(card('<div class="mut">No candidate hosts with supporting evidence.</div>', "s12"))


def page_attack(res) -> None:
    head("ATT&CK", f"Mapping file {res.mapping.get('mapping_version', '?')} \u00B7 {res.mapping.get('attack_framework', '')}")
    cnt = Counter(i.tactic for i in res.indicators)
    observed = {i.tactic for i in res.indicators if i.status == "observed"}
    cells = ""
    for t in TACTIC_ORDER + [t for t in cnt if t not in TACTIC_ORDER]:
        cls = "t"
        extra = ""
        if t in cnt:
            cls += " on" + ("" if t in observed else " inf")
            extra = f"<b>{cnt[t]}</b>"
        cells += f'<div class="{cls}" style="--c:{TACTIC_COLORS.get(t, "#a8bd91")}">{E(t)}{extra}</div>'
    bento(card(f'<div class="eyebrow">Kill-chain coverage</div><div class="kc" style="margin-top:12px">{cells}</div>'
               f'<div class="fine">Lit tiles have at least one indicator; dashed tiles are inferred only. Absence of a tile is not evidence of absence.</div>', "s12"))
    if not res.indicators:
        st.info("No indicators.")
        return
    c = st.columns(2)
    tac = c[0].multiselect("Tactic", sorted(cnt))
    sts = c[1].multiselect("Status", ["observed", "inferred"])
    rows = [i for i in res.indicators if (not tac or i.tactic in tac) and (not sts or i.status in sts)]
    table(pd.DataFrame([dict(id=i.indicator_id, time=iso(i.timestamp), host=i.host_id, tactic=i.tactic,
                             technique=i.technique_id or "(tactic-level only)", name=i.technique_name, status=i.status,
                             confidence=i.confidence, rule=i.rule_id, explanation=i.explanation,
                             limitations=i.limitations) for i in rows]))


def page_events(res) -> None:
    head("Events", "Normalised telemetry. Filter, search and inspect the raw record.")
    df = pd.DataFrame([e.to_row() for e in res.events]).drop(columns=["raw_event"], errors="ignore")
    if df.empty:
        st.info("No events were ingested.")
        return
    c = st.columns(4)
    types = c[0].multiselect("Event type", sorted(df["event_type"].dropna().unique()))
    hosts = c[1].multiselect("Host", sorted(df["host_id"].dropna().unique()))
    users = c[2].multiselect("User", sorted(df["username"].dropna().unique()))
    flagged = c[3].checkbox("Only records with quality flags")
    q = st.text_input("Text search (domain, process, command line, event id)")
    if types:
        df = df[df["event_type"].isin(types)]
    if hosts:
        df = df[df["host_id"].isin(hosts)]
    if users:
        df = df[df["username"].isin(users)]
    if flagged:
        df = df[df["quality_flags"].astype(str).str.len() > 0]
    if q:
        m = pd.Series(False, index=df.index)
        for col in ("domain", "process_name", "command_line", "event_id"):
            m |= df[col].astype(str).str.contains(q, case=False, na=False, regex=False)
        df = df[m]
    st.caption(f"{len(df):,} of {len(res.events):,} events")
    table(df, height=460)
    ev = st.selectbox("Inspect raw record", [""] + list(df["event_id"].head(500)))
    if ev:
        e = res.ctx.by_id.get(ev) or next((x for x in res.events if x.event_id == ev), None)
        if e:
            st.code(e.raw_event, language="json")


def page_report(res) -> None:
    head("Report", "Export the analysis or save it for later.")
    md = report.to_markdown(res)
    c = st.columns(3)
    c[0].download_button("Download Markdown report", md, "tracex_report.md", "text/markdown")
    c[1].download_button("Download JSON report", report.to_json(res), "tracex_report.json", "application/json")
    if c[2].button("Save analysis to SQLite (tracex.db)"):
        con = storage.connect("tracex.db")
        try:
            storage.save_analysis(con, res)
        finally:
            con.close()
        st.success("Saved to tracex.db")
    with st.container(border=True):
        st.markdown(md)


def page_quality(res) -> None:
    head("Data quality", "What was ingested, and what was wrong with it.")
    fs = res.file_summaries
    bento(kpi("Files", len(fs), i=0), kpi("Rows", f"{sum(f['rows'] for f in fs):,}", i=1),
          kpi("Flagged events", f"{sum(f['flagged_events'] for f in fs):,}", "kept, with quality flags", "#ffd60a", i=2),
          kpi("Errors / warnings", f"{sum(f['errors'] for f in fs)} / {sum(f['warnings'] for f in fs)}", i=3))
    if fs:
        table(pd.DataFrame(fs))
    head("Problems found while ingesting", "Records are kept and flagged, never dropped.")
    if res.ingest_errors:
        df = pd.DataFrame([vars(e) for e in res.ingest_errors])
        sev = st.multiselect("Severity", sorted(df["severity"].unique()), default=sorted(df["severity"].unique()))
        table(df[df["severity"].isin(sev)])
    else:
        st.success("No ingestion problems.")


# --------------------------------------------------------------------------- main
def main() -> None:
    show(f"<style>{theme_css()}</style>")
    with st.container(key="fx_host"):
        render_fx()                      # particle field, cursor spotlight, scroll parallax variable
    S = hud.init()
    res = _run_analysis(S)
    page = S["active"] if S["open"] else None
    st.session_state["source"] = S["source"] or "no dataset"
    header(res, FEATURE_LABEL.get(page, "Command center"))
    # Hidden marker: the constellation reads the selected node from here (session state stays the source of truth).
    show(f'<div class="tx-hud" data-label="{E(FEATURE_LABEL.get(page, ""))}"></div>')

    # Same column structure whether or not the console is open, so the constellation is never re-created
    # just because the panel opened; it only narrows to make room.
    with st.container(key="hud_layout"):
        main_col, side_col = st.columns([2.7, 1.15] if S["open"] else [1, 0.001], gap="medium")
        with main_col:
            render_tree(res, height=720)
            _shortcuts(S)
        if S["open"]:
            with side_col:
                hud.side_hud(S, FEATURE_LABEL)

    if page is None:
        st.caption("Select a node to open its console. Results appear below once a dataset has been analysed.")
        return
    show('<div class="tx-results"></div>')
    if res is None:
        bento(card('<div class="eyebrow">Results</div><div class="h">Nothing to show yet</div>'
                   '<div class="mut">Choose a data source in the console, then press the run button to analyse it.</div>', "s12"))
        return
    PAGE_FN[page](res)
    show('<div class="foot">Local prototype. Not a SIEM integration; the next-target index is a heuristic, not a calibrated probability.</div>')


PAGE_FN.update({"Overview": page_overview, "Incidents": page_incidents, "Graph": page_graph,
                "Lateral movement": page_lateral, "Next targets": page_targets, "ATT&CK": page_attack,
                "Events": page_events, "Report": page_report, "Data quality": page_quality})
main()
