"""Contextual side HUD: state, data-source manager, per-feature conditions and execution.

Architecture (all state lives in ``st.session_state["hud"]``, one dict):
  * ``active``   selected feature page key (or None = default console)
  * ``open``     whether the side HUD is shown
  * ``cfg``      *staged* analysis Config values (what the controls show)
  * ``applied_*`` what the last "Run" committed; the analysis only ever uses these
Widgets are rebuilt from this dict on every run, so settings and datasets survive switching features
and closing/reopening the console.
"""
from __future__ import annotations

import html
import io
import json
import re
from zoneinfo import ZoneInfo

import pandas as pd
import streamlit as st

from tracex.config import Config

MAX_BYTES = 25 * 1024 * 1024
ASSET_COLS = {"host_id", "ip", "role", "criticality"}

RUN = {"Overview": "Analyse Dataset", "Incidents": "Detect Incidents", "Graph": "Reconstruct Attack",
       "Lateral movement": "Detect Lateral Movement", "Next targets": "Rank Next Targets", "ATT&CK": "Map ATT&CK",
       "Events": "Reload Events", "Report": "Generate Report", "Data quality": "Check Data Quality"}

# Only real tracex.config.Config fields. (field, kind, label, *range)
_ALERT = ("alert_threshold", "slider", "Lateral alert threshold", 0.1, 0.95, 0.05)
_CONFIRM = ("confirm_threshold", "slider", "Confirmation threshold", 0.3, 0.99, 0.05)
_SUSPECT = ("suspected_only_incidents", "check", "Include suspected-only incidents")
_WINDOW = ("correlation_window_s", "int", "Auth/network correlation window (s)", 10, 3600)
COND = {
    None: [_ALERT, _CONFIRM, _SUSPECT],
    "Overview": [_ALERT, _CONFIRM, _SUSPECT],
    "Incidents": [_WINDOW, ("remote_exec_window_s", "int", "Follow-up process window (s)", 10, 3600), _CONFIRM,
                  ("large_transfer_bytes", "mb", "Large transfer (MB)", 1, 10000), _SUSPECT],
    "Graph": [("allow_cdn_fallback", "check", "Allow public CDN fallback for graphs")],
    "Lateral movement": [_ALERT, _CONFIRM, ("infrastructure_port_factor", "slider", "Routine infrastructure traffic factor", 0.0, 1.0, 0.05),
                         ("baseline_min_hours", "float", "Baseline duration (h)", 1.0, 720.0), _WINDOW],
    "Next targets": [("risk_top_n", "int", "Show top-N next targets", 1, 20)],
    "Events": [("assume_tz", "tz", "Time zone for naive timestamps"), ("business_tz", "tz", "Business time zone")],
    "Data quality": [("assume_tz", "tz", "Time zone for naive timestamps")],
}
NOTE = {"Graph": "Incident choice and edge toggles are interactive in the graph view below.",
        "ATT&CK": "ATT&CK mapping is rule-based (data/attack_mapping.json) and has no analysis parameters. Tactic and status filters are in the results below.",
        "Report": "Reports are built from the current analysis. Download or save them from the results below."}


# --------------------------------------------------------------------------- state
def init() -> dict:
    S = st.session_state.get("hud")
    if S is None:
        base = Config().to_dict()
        S = st.session_state["hud"] = dict(
            active=None, open=True, cfg=dict(base), applied_cfg=dict(base), applied_inputs=None, src=("sample", (), None),
            mode="Synthetic", synth="Bundled sample scenario", seed=42, loss=0.0, scale=1.0,
            files=[], asset=None, info=[], errors=[], up_n=0, status=None, source="")
    return S


def select(page: str) -> None:
    S = init()
    S["active"], S["open"] = page, True


def close() -> None:
    S = init()
    S["active"], S["open"] = None, False


def open_console() -> None:
    init()["open"] = True


def applied_config(S: dict) -> Config:
    return Config.from_dict(S["applied_cfg"])


def _source_label(src) -> str:
    kind, a, _ = src
    if kind == "sample":
        return "Bundled sample scenario (fictional data)"
    if kind == "synthetic":
        return f"Synthetic scenario (seed {a[0]}, loss {a[1]:.0%}, scale {a[2]:g})"
    return f"{len(a)} uploaded file(s)"


def run() -> None:
    S = init()
    if S["src"] is None:
        S["status"] = ("err", "Choose or upload a dataset first.")
        return
    S["applied_cfg"], S["applied_inputs"] = dict(S["cfg"]), S["src"]
    S["source"], S["status"] = _source_label(S["src"]), ("run", "")
    if S["active"] is None:        # running from the default console: show the overview results
        S["active"] = "Overview"
    S["open"] = True


def _clear() -> None:
    S = init()
    S.update(files=[], asset=None, info=[], errors=[], src=None, up_n=S["up_n"] + 1)


# --------------------------------------------------------------------------- data source manager
@st.cache_data(show_spinner=False, max_entries=16)
def inspect_upload(name: str, data: bytes) -> dict:
    """Validate and parse one upload. Never raises; returns {ok, error, rows, columns, preview, asset, skip}."""
    out = dict(name=name, size=len(data), ok=False, error=None, rows=0, columns=[], preview=None, asset=False,
               skip=name.lower() == "ground_truth.json")
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ("csv", "json", "jsonl"):
        out["error"] = f"Unsupported type '.{ext}'. Use CSV, JSON or JSONL."
        return out
    if not data.strip():
        out["error"] = "The file is empty."
        return out
    if len(data) > MAX_BYTES:
        out["error"] = f"The file is {len(data) / 1e6:.1f} MB; the limit is {MAX_BYTES // 1024 // 1024} MB."
        return out
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        out["error"] = "Not UTF-8 text. Re-export it as UTF-8."
        return out
    try:
        if ext == "csv":
            df = pd.read_csv(io.StringIO(text))
        else:
            try:
                obj = json.loads(text)
            except ValueError:
                obj = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
            if isinstance(obj, dict):
                obj = next((v for v in obj.values() if isinstance(v, list)), [obj])
            df = pd.json_normalize(obj)
    except Exception as exc:
        out["error"] = f"Could not parse as {ext.upper()}: {str(exc)[:140]}"
        return out
    if df.empty or len(df.columns) == 0:
        out["error"] = "No data rows were found."
        return out
    out.update(ok=True, rows=len(df), columns=[(str(c), str(t)) for c, t in df.dtypes.items()],
               preview=df.head(5).astype(str), asset=ext == "csv" and ASSET_COLS <= set(map(str, df.columns)))
    return out


def _size(n: int) -> str:
    return f"{n / 1024:.0f} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} MB"


def _upload(S: dict) -> None:
    ups = st.file_uploader("CSV / JSON / JSONL telemetry, or the files of a generated scenario", type=["csv", "json", "jsonl"],
                           accept_multiple_files=True, key=f"hud_up_{S['up_n']}")
    if ups:  # a new selection replaces the previous dataset
        files, asset, info, errs = [], None, [], []
        for f in ups:
            data = f.getvalue()
            i = inspect_upload(f.name, data)
            if not i["ok"]:
                errs.append(f"{f.name}: {i['error']}")
                continue
            info.append(i)
            if i["asset"]:
                asset = data
            elif not i["skip"]:
                files.append((f.name, data))
        S.update(files=files, asset=asset, info=info, errors=errs)
    for e in S["errors"]:
        st.error(e)
    S["src"] = ("files", tuple(S["files"]), S["asset"]) if S["files"] else None
    if S["info"]:
        names = [i["name"] for i in S["info"]]
        st.markdown(f"**{names[0] if len(names) == 1 else f'{len(names)} files'}** · {_size(sum(i['size'] for i in S['info']))} · "
                    f"{sum(i['rows'] for i in S['info']):,} rows")
        for i in S["info"]:
            role = "ignored (ground truth)" if i["skip"] else "asset inventory" if i["asset"] else "telemetry"
            with st.expander(f"{i['name']} · {_size(i['size'])} · {i['rows']:,} rows · {len(i['columns'])} columns · {role}"):
                st.dataframe(i["preview"], hide_index=True)
                st.caption("Columns: " + ", ".join(f"{c} ({t})" for c, t in i["columns"]))
        st.caption("Format and field mapping are checked by the analysis; problems appear under Data Quality.")
        st.button("Clear dataset", key="hud_clear", on_click=_clear)
    elif not S["errors"]:
        st.caption("No dataset yet. Choose files above (choosing again replaces them).")


def data_source(S: dict) -> None:
    mode = st.radio("Source type", ["Synthetic", "Upload"], index=["Synthetic", "Upload"].index(S["mode"]), horizontal=True,
                    key="hud_mode", label_visibility="collapsed")
    S["mode"] = mode
    if mode == "Upload":
        _upload(S)
        return
    kinds = ["Bundled sample scenario", "Generate new scenario"]
    S["synth"] = st.selectbox("Scenario", kinds, index=kinds.index(S["synth"]), key="hud_synth")
    if S["synth"] == kinds[0]:
        S["src"] = ("sample", (), None)
        st.caption("data/sample: fictional hosts, users and domains.")
        return
    c = st.columns(2)
    S["seed"] = int(c[0].number_input("Seed", 0, 1_000_000, int(S["seed"]), key="hud_seed"))
    S["loss"] = float(c[1].slider("Event loss", 0.0, 0.5, float(S["loss"]), 0.05, key="hud_loss",
                                  help="Fraction of events randomly dropped, to test robustness to incomplete telemetry."))
    S["scale"] = float(st.slider("Benign activity scale", 0.5, 3.0, float(S["scale"]), 0.25, key="hud_scale"))
    S["src"] = ("synthetic", (S["seed"], S["loss"], S["scale"]), None)
    st.caption("Generated by tracex.synthetic: reproducible and entirely fictional.")


# --------------------------------------------------------------------------- conditions + execution
def _valid_tz(name: str) -> bool:
    try:
        ZoneInfo(name)
        return True
    except Exception:
        return False


def _control(S: dict, page, spec: tuple) -> None:
    f, kind, label, *a = spec
    cur, key = S["cfg"][f], f"c_{page}_{f}"
    if kind == "slider":
        v = st.slider(label, a[0], a[1], float(cur), a[2], key=key)
    elif kind == "int":
        v = int(st.number_input(label, a[0], a[1], int(cur), key=key))
    elif kind == "float":
        v = float(st.number_input(label, a[0], a[1], float(cur), key=key))
    elif kind == "mb":
        v = int(st.number_input(label, a[0], a[1], int(cur // 1_000_000), key=key)) * 1_000_000
    elif kind == "check":
        v = st.checkbox(label, value=bool(cur), key=key)
    else:
        t = st.text_input(label, cur, key=key)
        if _valid_tz(t):
            v = t
        else:
            st.error(f"Unknown time zone '{t}'. Keeping {cur}.")
            v = cur
    S["cfg"][f] = v


def conditions(S: dict, page) -> None:
    spec = COND.get(page, [])
    for s in spec:
        _control(S, page, s)
    if not spec:
        st.caption(NOTE.get(page, "This feature has no analysis parameters."))
    elif page in NOTE:
        st.caption(NOTE[page])
    c = S["cfg"]
    if c["confirm_threshold"] < c["alert_threshold"]:
        c["confirm_threshold"] = c["alert_threshold"]
        st.caption("Confirmation threshold raised to match the alert threshold.")


def execution(S: dict, page) -> None:
    if S["src"] is None:
        st.warning("Choose or upload a dataset to enable analysis.")
    st.button(RUN.get(page, "Run Investigation"), type="primary", key="hud_run", on_click=run, disabled=S["src"] is None)
    if S["applied_inputs"] is not None and (S["cfg"] != S["applied_cfg"] or S["src"] != S["applied_inputs"]):
        st.caption("Unapplied changes. Run to apply them.")
    kind, msg = S["status"] or (None, "")
    if kind == "ok":
        st.success(msg)
    elif kind == "err":
        st.error(msg)


def _sec(n: int, title: str) -> None:
    st.markdown(f'<div class="tx-sec"><span>{n:02d}</span>{html.escape(title)}</div>', unsafe_allow_html=True)


def _meta(S: dict) -> None:
    """Status light + three-step rail. Both are derived from real state, not decoration:
    1 dataset chosen, 2 conditions applied (staged == applied), 3 analysis current and successful."""
    staged, applied = S["src"], S["applied_inputs"]
    kind = (S["status"] or (None,))[0]
    changed = applied is not None and (S["cfg"] != S["applied_cfg"] or staged != applied)
    if kind == "err":
        led, txt = "err", "Run failed"
    elif staged is None:
        led, txt = "idle", "No dataset"
    elif applied is None:
        led, txt = "warn", "Ready, not run"
    elif changed:
        led, txt = "warn", "Unapplied changes"
    else:
        led, txt = "ok", "Analysis current"
    steps = [staged is not None, applied is not None and not changed, led == "ok"]
    rail = "".join(f'<i class="{"on" if s else ""}"></i>' for s in steps)
    st.markdown(f'<div class="tx-meta"><span class="tx-led {led}"></span><span>{txt.upper()}</span>'
                f'<span class="tx-rail" aria-hidden="true">{rail}</span></div>', unsafe_allow_html=True)


def side_hud(S: dict, label_of: dict) -> None:
    page = S["active"]
    slug = re.sub(r"\W+", "_", page or "default")
    with st.container(key=f"hud_side_{slug}"):  # new key per feature -> the panel re-mounts and its entrance animation replays
        top = st.columns([6, 1], vertical_alignment="center")
        top[0].markdown(f'<div class="eyebrow">Command console</div><div class="h">{html.escape(label_of.get(page, "Mission setup"))}</div>',
                        unsafe_allow_html=True)
        top[1].button("\u2715", key="hud_close", on_click=close, help="Close the console")
        _meta(S)
        _sec(1, "Data source")
        data_source(S)
        _sec(2, "Conditions")
        conditions(S, page)
        _sec(3, "Execution")
        execution(S, page)
