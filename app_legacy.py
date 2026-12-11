"""TraceX legacy dashboard.  Launch with:  streamlit run app_legacy.py"""
from __future__ import annotations

import json
from dataclasses import fields
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from tracex import report, storage
from tracex.config import SAMPLE_DIR, Config
from tracex.graph import build_graph, graph_summary, render_html
from tracex.pipeline import analyze_directory, analyze_files
from tracex.risk import DISCLAIMER
from tracex.util import iso

st.set_page_config(page_title="TraceX SOC", layout="wide")

SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "⚪"}
STATUS_ICON = {"confirmed": "🔴 confirmed", "probable": "🟠 probable", "suspected": "🟡 suspected",
               "no_evidence": "⚪ no evidence"}


# --------------------------------------------------------------------------- sidebar
def sidebar_config() -> Config:
    st.sidebar.header("Settings")
    cfg = Config()
    with st.sidebar.expander("Thresholds and windows", expanded=False):
        cfg.assume_tz = st.text_input("Timezone for naive timestamps", cfg.assume_tz)
        cfg.correlation_window_s = st.number_input("Auth/network correlation window (s)", 10, 3600, cfg.correlation_window_s)
        cfg.remote_exec_window_s = st.number_input("Follow-up process window (s)", 10, 3600, cfg.remote_exec_window_s)
        cfg.alert_threshold = st.slider("Lateral alert threshold", 0.1, 0.95, cfg.alert_threshold, 0.05)
        cfg.confirm_threshold = st.slider("Confirmation threshold", 0.3, 0.99, cfg.confirm_threshold, 0.05)
        cfg.baseline_min_hours = st.number_input("Baseline duration (h)", 1.0, 720.0, float(cfg.baseline_min_hours))
        cfg.large_transfer_bytes = int(st.number_input("Large transfer (MB)", 1, 10000, cfg.large_transfer_bytes // 1_000_000)) * 1_000_000
        cfg.risk_top_n = st.number_input("Show top-N next targets", 1, 20, cfg.risk_top_n)
        cfg.business_tz = st.text_input("Business timezone", cfg.business_tz)
    return cfg


def load_data(cfg: Config):
    st.sidebar.header("Data")
    if st.sidebar.button("Load synthetic sample"):
        st.session_state["result"] = analyze_directory(SAMPLE_DIR, cfg)
        st.session_state["source"] = "synthetic sample (fictional data)"
    files = st.sidebar.file_uploader("Upload CSV / JSON telemetry", type=["csv", "json", "jsonl"],
                                     accept_multiple_files=True)
    assets = st.sidebar.file_uploader("Optional asset inventory (CSV: host_id, ip, role, criticality)", type=["csv"])
    if st.sidebar.button("Analyse uploaded files") and files:
        items = [(f.name, f.getvalue()) for f in files]
        st.session_state["result"] = analyze_files(items, assets.getvalue() if assets else None, cfg)
        st.session_state["source"] = f"{len(files)} uploaded file(s)"
    return st.session_state.get("result")


# --------------------------------------------------------------------------- views
def events_df(res) -> pd.DataFrame:
    rows = [e.to_row() for e in res.events]
    df = pd.DataFrame(rows)
    return df.drop(columns=["raw_event"], errors="ignore")


def tab_overview(res):
    st.caption(f"Source: {st.session_state.get('source', '-')}")
    c = st.columns(5)
    c[0].metric("Events", len(res.events))
    c[1].metric("Incidents", len(res.incidents))
    c[2].metric("Lateral alerts", sum(1 for a in res.alerts if a.outcome != "attempt_failed"))
    c[3].metric("Confirmed hosts", sum(1 for s in res.host_status.values() if s.status == "confirmed"))
    c[4].metric("Probable hosts", sum(1 for s in res.host_status.values() if s.status == "probable"))
    for w in res.warnings:
        st.warning(w)
    if not res.incidents:
        st.info("No multi-host attack evidence met the thresholds. Benign remote activity is listed in the Lateral Movement tab.")
    for inc in res.incidents:
        st.subheader(f"{SEV_ICON.get(inc.severity, '')} {inc.incident_id} - {inc.severity.upper()}")
        st.write(inc.summary)
        ep = inc.entry_point
        st.markdown(f"**Probable entry point:** `{ep['host']}` at {iso(ep['time'])} (confidence {ep['confidence']:.2f}). {ep['vector']}.")
        st.caption(ep["caveat"])
        if inc.attempted_targets:
            st.markdown("**Attempted, not achieved:** " + ", ".join(f"`{t['host']}`" for t in inc.attempted_targets))
    st.subheader("Host status")
    st.dataframe(pd.DataFrame([dict(host=h, status=STATUS_ICON[s.status], role=s.role, criticality=s.criticality,
                                    telemetry="yes" if s.has_telemetry else "NONE", first_evidence=iso(s.first_evidence),
                                    notes="; ".join(s.notes[:2])) for h, s in sorted(res.host_status.items())]),
                 use_container_width=True, hide_index=True)


def tab_events(res):
    df = events_df(res)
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
    st.caption(f"{len(df)} of {len(res.events)} events")
    st.dataframe(df, use_container_width=True, hide_index=True)
    ev = st.selectbox("Inspect raw record", [""] + list(df["event_id"].head(500)))
    if ev:
        e = res.ctx.by_id.get(ev) or next((x for x in res.events if x.event_id == ev), None)
        if e:
            st.code(e.raw_event, language="json")


def tab_timeline(res):
    if not res.incidents:
        st.info("No incident timeline to show.")
        return
    for inc in res.incidents:
        st.subheader(f"{inc.incident_id} timeline")
        df = pd.DataFrame([dict(time=iso(e["timestamp"]), host=e["host"], tactic=e["tactic"], title=e["title"],
                                status=e["status"], confidence=round(e["confidence"], 2), detail=e["detail"],
                                evidence=", ".join(e["event_ids"][:6])) for e in inc.timeline])
        st.caption("Rows marked 'inferred' are heuristic judgements; 'observed' rows are backed directly by the listed events.")
        st.dataframe(df, use_container_width=True, hide_index=True)
        try:
            import altair as alt
            cdf = pd.DataFrame([dict(time=e["timestamp"], host=e["host"], tactic=e["tactic"], status=e["status"])
                                for e in inc.timeline])
            st.altair_chart(alt.Chart(cdf).mark_circle(size=120).encode(
                x="time:T", y=alt.Y("host:N", sort=None), color="tactic:N",
                shape="status:N", tooltip=["time", "host", "tactic", "status"]).properties(height=220),
                use_container_width=True)
        except Exception:
            st.caption("(altair not available - table view only)")
        st.markdown("**ATT&CK stages**")
        for s in inc.stages:
            st.write(f"- **{s['tactic']}** ({s['status']}): " +
                     ", ".join(f"{t['id'] or 'tactic-level'} [{t['status']}]" for t in s["techniques"]) +
                     f" - {', '.join(s['hosts'])}")


def tab_graph(res):
    if not res.incidents:
        st.info("No incident graph to show.")
        return
    c = st.columns(3)
    pick = c[0].selectbox("Incident", [i.incident_id for i in res.incidents])
    comms = c[1].checkbox("Show ordinary communication", True)
    preds = c[2].checkbox("Show predicted next targets", True)
    inc = next(i for i in res.incidents if i.incident_id == pick)
    G = build_graph(res, inc, include_comms=comms, include_predictions=preds)
    st.caption(f"{graph_summary(G)} - click a host or edge for its evidence. Predicted edges are not observed events.")
    components.html(render_html(G, 620), height=640, scrolling=False)


def tab_lateral(res):
    st.subheader("Alerts")
    if not res.alerts:
        st.info("No lateral-movement alerts.")
    for a in res.alerts:
        with st.expander(f"{SEV_ICON.get(a.severity, '')} {a.alert_id}: {a.src_host} → {a.dst_host}"
                         f"{' as ' + a.user if a.user else ''} | {a.outcome} | {a.severity} | score {a.score:.2f}"):
            st.write(a.explanation)
            st.write(f"Time {iso(a.timestamp)} · evidence **{a.evidence_status}** · ports {a.ports or '-'} · "
                     f"logon type {a.logon_type if a.logon_type is not None else '-'} · {a.event_count} record(s)")
            st.dataframe(pd.DataFrame(a.signals), hide_index=True, use_container_width=True)
            for g in a.telemetry_gaps:
                st.warning(g)
            st.caption("Supporting events: " + ", ".join(a.supporting_event_ids[:30]))
    st.subheader("Evaluated and suppressed (not alerted)")
    st.caption(f"Remote relationships scoring below the {res.cfg.alert_threshold:.2f} alert threshold. Shown for transparency.")
    st.dataframe(pd.DataFrame([dict(src=s.src_host, dst=s.dst_host, user=s.user, score=round(s.score, 2), records=s.count,
                                    signals=", ".join(s.signals), first=iso(s.first), last=iso(s.last))
                               for s in res.lateral.suppressed]), hide_index=True, use_container_width=True)


def tab_targets(res):
    st.warning(DISCLAIMER)
    if not res.incidents:
        st.info("No incident, so no ranking.")
        return
    for inc in res.incidents:
        st.subheader(f"{inc.incident_id}: predicted next targets")
        if not inc.risk_ranking:
            st.write("No candidate hosts with supporting evidence.")
            continue
        st.dataframe(pd.DataFrame([dict(rank=r["rank"], host=r["host_id"], risk_index=r["score"], label=r["label"],
                                        role=r["role"], criticality=r["criticality"],
                                        caveats="; ".join(r["notes"])) for r in inc.risk_ranking[:res.cfg.risk_top_n]]),
                     hide_index=True, use_container_width=True)
        for r in inc.risk_ranking[:res.cfg.risk_top_n]:
            with st.expander(f"#{r['rank']} {r['host_id']} - index {r['score']:.2f}"):
                st.dataframe(pd.DataFrame([dict(factor=f["label"], weight=f["weight"], value=f["value"],
                                                contribution=f["contribution"], available=f["available"],
                                                detail=f["detail"]) for f in r["factors"]]),
                             hide_index=True, use_container_width=True)


def tab_attack(res):
    st.caption(f"Mapping file version {res.mapping.get('mapping_version')} - {res.mapping.get('attack_framework', '')}")
    st.dataframe(pd.DataFrame([dict(id=i.indicator_id, time=iso(i.timestamp), host=i.host_id, tactic=i.tactic,
                                    technique=i.technique_id or "(tactic-level only)", name=i.technique_name,
                                    status=i.status, confidence=i.confidence, rule=i.rule_id,
                                    explanation=i.explanation, limitations=i.limitations) for i in res.indicators]),
                 hide_index=True, use_container_width=True)


def tab_report(res):
    md = report.to_markdown(res)
    c = st.columns(3)
    c[0].download_button("Download Markdown report", md, "tracex_report.md", "text/markdown")
    c[1].download_button("Download JSON report", report.to_json(res), "tracex_report.json", "application/json")
    if c[2].button("Save analysis to SQLite (tracex.db)"):
        con = storage.connect("tracex.db")
        storage.save_analysis(con, res)
        st.success("Saved to tracex.db")
    st.markdown(md)


def tab_quality(res):
    st.subheader("Files")
    st.dataframe(pd.DataFrame(res.file_summaries), hide_index=True, use_container_width=True)
    st.subheader("Problems found while ingesting (records are kept and flagged, never dropped)")
    st.dataframe(pd.DataFrame([vars(e) for e in res.ingest_errors]), hide_index=True, use_container_width=True)


# --------------------------------------------------------------------------- main
def main():
    st.title("TraceX SOC")
    st.caption("Reconstructing multi-stage attacks and anticipating lateral movement from fragmented telemetry. "
               "Local prototype - not a SIEM integration, not production-grade prediction.")
    cfg = sidebar_config()
    res = load_data(cfg)
    if res is None:
        st.info("Load the synthetic sample or upload auth / DNS / process / network files (CSV or JSON) from the sidebar.")
        st.stop()
    tabs = st.tabs(["Overview", "Events", "Timeline", "Graph", "Lateral Movement", "Next Targets",
                    "ATT&CK", "Report", "Data Quality"])
    for tab, fn in zip(tabs, (tab_overview, tab_events, tab_timeline, tab_graph, tab_lateral, tab_targets,
                              tab_attack, tab_report, tab_quality)):
        with tab:
            fn(res)


main()
