"""TraceX SOC - banyan-tree dashboard.

Launch with:  streamlit run app_pro.py

Concept
* The app is a banyan tree. The canopy is the evidence cloud; nine aerial roots drop to the ground and
  each root is one feature (Overview, Incidents, Graph, ...). The root of the section you are in glows amber.
* Palette: sage green (primary), walnut brown (secondary), amber glow (accent).
* Motion: roots grow down on load, the canopy sways and drifts with scroll, fireflies float, a thin amber
  root grows down the left edge as you scroll, and cards rise into view (CSS scroll-driven animation where
  the browser supports it, staggered fade-up elsewhere). All of it is switched off for reduced-motion users.
* Everything that comes from telemetry is passed through html.escape() before it is placed in HTML.
"""
from __future__ import annotations

import html
import json
import random
from collections import Counter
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
from tracex.util import iso

st.set_page_config(page_title="TraceX SOC", page_icon="\U0001F333", layout="wide",
                   initial_sidebar_state="expanded")

PAGES = ["Overview", "Incidents", "Graph", "Lateral movement", "Next targets", "ATT&CK", "Events", "Report",
         "Data quality"]
SAGE, WALNUT, AMBER = "#8fa98b", "#7a5c45", "#ffb347"
SEV_COLOR = {"critical": "#e4685a", "high": "#f0a03c", "medium": "#d9c45f", "low": "#8fb98a", "info": "#a79d8b"}
STATUS_COLOR = {"confirmed": "#e4685a", "probable": "#f0a03c", "suspected": "#d9c45f", "no_evidence": "#7d725f",
                "observed": "#8fb98a", "inferred": "#d9c45f", "success": "#e4685a", "attempt_failed": "#8c8372"}
STATUS_ORDER = {"confirmed": 0, "probable": 1, "suspected": 2, "no_evidence": 3}
_EARTH = ["#d9a441", "#c98a2b", "#b5651d", "#c0704a", "#a68a64", "#c7b27a", "#9cae7f", "#7f9c78", "#6f8f72",
          "#5f8a8b", "#8fb7a3", "#b7c79a", "#d4a373", "#a0805c"]
TACTIC_COLORS = {t: _EARTH[i % len(_EARTH)] for i, t in enumerate(TACTIC_ORDER)}


# --------------------------------------------------------------------------- the banyan
def _canopy_svg() -> str:
    rnd = random.Random(11)
    layers = [("l1", "#3b543f", 26, (40, 120), (46, 78)), ("l2", "#587a5e", 24, (50, 135), (40, 68)),
              ("l3", "#8fa98b", 22, (58, 150), (32, 58))]
    g = ""
    for name, col, n, (y0, y1), (r0, r1) in layers:
        cs = "".join(f'<circle cx="{rnd.uniform(-20, 1220):.0f}" cy="{rnd.uniform(y0, y1):.0f}" r="{rnd.uniform(r0, r1):.0f}"/>'
                     for _ in range(n))
        g += f'<g class="lay {name}" fill="{col}">{cs}</g>'
    glints = "".join(f'<circle class="gl" style="--d:{rnd.uniform(0, 6):.1f}s" cx="{rnd.uniform(40, 1160):.0f}" '
                     f'cy="{rnd.uniform(40, 150):.0f}" r="{rnd.uniform(2.5, 5):.1f}"/>' for _ in range(16))
    return (f'<svg class="canopy" viewBox="0 0 1200 200" preserveAspectRatio="none" aria-hidden="true">{g}'
            f'<g fill="{AMBER}">{glints}</g></svg>')


def _root_svg(k: int) -> str:
    rnd = random.Random(100 + k)
    a, b, c, d = (rnd.uniform(-18, 18) for _ in range(4))
    path = f"M50 0 C{50 + a:.0f} 50,{50 + b:.0f} 95,{50 + c:.0f} 140 S{50 + d:.0f} 175,50 200"
    sgn = rnd.choice([-1, 1])
    tend = f"M{50 + c:.0f} 140 q{sgn * 16} 14 {sgn * 22} 40"
    return (f'<svg viewBox="0 0 100 200" preserveAspectRatio="none" aria-hidden="true"><path class="r" d="{path}"/>'
            f'<path class="hl" d="{path}"/><path class="tn" d="{tend}"/></svg>')


_CANOPY = _canopy_svg()
_ROOTS = [_root_svg(k) for k in range(len(PAGES))]
_FLIES = "".join(
    f'<i style="--x:{random.Random(k).uniform(4, 96):.0f}%;--y:{random.Random(k + 50).uniform(20, 85):.0f}%;'
    f'--t:{random.Random(k + 9).uniform(6, 11):.1f}s;--d:{random.Random(k + 3).uniform(0, 6):.1f}s"></i>' for k in range(14))


def tree_html(active) -> str:
    roots = "".join(
        f'<div class="root{" on" if name == active else ""}" style="--i:{k};--w:{5 + (k * 5) % 4}px">{_ROOTS[k]}<span class="nub"></span></div>'
        for k, name in enumerate(PAGES))
    return (f'<div class="tree"><div class="sunrays"></div><div class="cw">{_CANOPY}</div><div class="flies">{_FLIES}</div>'
            f'<div class="trunk"></div><div class="roots">{roots}</div><div class="ground"></div></div>')


# hovering a nav label lights the matching root (:has() support is required; harmless where missing)
_HOVER_CSS = "".join(
    f'.stApp:has([data-testid="stRadio"] label:nth-of-type({k}):hover) .root:nth-child({k}) .r{{stroke:#c98a2b}}'
    f'.stApp:has([data-testid="stRadio"] label:nth-of-type({k}):hover) .root:nth-child({k}) .nub{{opacity:1}}'
    for k in range(1, len(PAGES) + 1))

# --------------------------------------------------------------------------- theme
THEME_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
:root{--bg:#120e0b;--wal:#5c4033;--wal2:#7a5c45;--wal3:#a07a58;--sage:#8fa98b;--sage2:#6f8f72;--sage3:#4d6a52;
--amber:#ffb347;--amber2:#f5a524;--txt:#f2ede3;--mut:#a79d8b;--stroke:rgba(214,190,160,.15);--card-h:rgba(255,179,71,.06)}
.stApp,.stApp .stMarkdown,.stApp .stMarkdown *,.stApp button,.stApp label,.stApp input{
font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","Inter","Segoe UI Variable","Segoe UI",sans-serif}
html,body,section.main,[data-testid="stMain"]{scroll-behavior:smooth}
.stApp{color:var(--txt);background:radial-gradient(900px 520px at 50% -8%,rgba(255,179,71,.14),transparent 62%),
radial-gradient(800px 520px at 0% 30%,rgba(111,143,114,.16),transparent 60%),
radial-gradient(700px 480px at 100% 70%,rgba(92,64,51,.35),transparent 62%),var(--bg)}
header[data-testid="stHeader"]{background:transparent}
.block-container{max-width:1280px;padding-top:1.2rem;padding-bottom:4rem}
section[data-testid="stSidebar"]{background:rgba(24,17,12,.92);backdrop-filter:blur(20px);border-right:1px solid var(--stroke)}
section[data-testid="stSidebar"] .stButton>button{width:100%}

/* ---------- keyframes */
@keyframes rise{from{opacity:0;translate:0 30px;scale:.975}to{opacity:1;translate:0 0;scale:1}}
@keyframes grow{from{width:0}}
@keyframes drop{from{clip-path:inset(0 -40px 100% -40px)}to{clip-path:inset(0 -40px -40px -40px)}}
@keyframes sway{from{transform:rotate(-.5deg) translateX(-6px)}to{transform:rotate(.5deg) translateX(6px)}}
@keyframes breathe{0%,100%{opacity:.75}50%{opacity:1}}
@keyframes pulse{0%,100%{box-shadow:0 0 18px 6px rgba(255,179,71,.45)}50%{box-shadow:0 0 30px 12px rgba(255,179,71,.7)}}
@keyframes twinkle{0%,100%{opacity:.25}50%{opacity:1}}
@keyframes float{0%{transform:translate(0,0);opacity:0}15%{opacity:.9}50%{transform:translate(18px,-26px)}85%{opacity:.8}100%{transform:translate(-10px,-58px);opacity:0}}
@keyframes par{to{transform:translateY(-34px) scale(1.03);opacity:.45}}
@keyframes par2{to{transform:translateY(-22px);opacity:.35}}
@keyframes prog{from{transform:scaleY(.02)}to{transform:scaleY(1)}}

/* ---------- the tree */
.tree{position:relative;height:300px;margin:0;isolation:isolate}
.sunrays{position:absolute;inset:-70px -8% 0;z-index:-1;background:radial-gradient(55% 75% at 50% 0%,rgba(255,179,71,.26),transparent 72%);animation:breathe 7s ease-in-out infinite}
.cw{position:absolute;left:0;right:0;top:0;height:175px;z-index:3}
.canopy{width:100%;height:100%;display:block;filter:drop-shadow(0 14px 18px rgba(0,0,0,.5));animation:sway 9s ease-in-out infinite alternate;transform-origin:50% 0}
.gl{animation:twinkle 4s ease-in-out infinite;animation-delay:var(--d,0s)}
.flies{position:absolute;inset:0;z-index:4;pointer-events:none}
.flies i{position:absolute;left:var(--x);top:var(--y);width:5px;height:5px;border-radius:50%;background:var(--amber);
box-shadow:0 0 10px 3px rgba(255,179,71,.65);opacity:0;animation:float var(--t) ease-in-out infinite;animation-delay:var(--d)}
.trunk{position:absolute;left:50%;top:110px;bottom:8px;width:130px;margin-left:-65px;z-index:1;filter:blur(7px);border-radius:50px 50px 0 0;
background:linear-gradient(90deg,transparent,rgba(92,64,51,.55) 30%,rgba(122,92,69,.7) 50%,rgba(92,64,51,.55) 70%,transparent)}
.roots{position:absolute;left:0;right:0;top:118px;height:172px;display:grid;grid-template-columns:repeat(9,minmax(0,1fr));z-index:2}
.root{position:relative;height:100%;animation:drop 1.6s cubic-bezier(.2,.7,.2,1) both;animation-delay:calc(var(--i)*110ms + 250ms)}
.root svg{width:100%;height:100%;overflow:visible;display:block}
.root path{fill:none;vector-effect:non-scaling-stroke;stroke-linecap:round}
.root .r{stroke:var(--wal2);stroke-width:var(--w);transition:stroke .35s}
.root .hl{stroke:var(--wal3);stroke-width:1.5px;opacity:.5;transform:translateX(-1.5px)}
.root .tn{stroke:var(--wal2);stroke-width:2px;opacity:.75}
.nub{position:absolute;left:50%;bottom:-8px;width:16px;height:16px;margin-left:-8px;border-radius:50%;opacity:.4;transition:opacity .35s;
background:radial-gradient(circle,var(--amber) 0 35%,rgba(255,179,71,0) 72%)}
.root.on .r{stroke:#b9812f;filter:drop-shadow(0 0 7px rgba(255,179,71,.6))}
.root.on .nub{opacity:1;animation:pulse 2.4s ease-in-out infinite}
.ground{position:absolute;left:-1%;right:-1%;bottom:0;height:18px;z-index:1;border-radius:50% 50% 0 0/100% 100% 0 0;
background:linear-gradient(#4a3326,#2a1c13);box-shadow:inset 0 3px 16px rgba(143,169,139,.3)}
@media(max-width:900px){.tree{display:none}}

/* ---------- scroll + reveal motion */
.reveal,div[data-testid="stDataFrame"],div[data-testid="stExpander"],div[data-testid="stAlert"],
div[data-testid="stVegaLiteChart"],div[data-testid="stDownloadButton"]{
animation:rise .75s cubic-bezier(.2,.7,.2,1) both;animation-delay:calc(var(--i,0)*70ms)}
@supports (animation-timeline:view()){
.reveal,div[data-testid="stDataFrame"],div[data-testid="stExpander"],div[data-testid="stAlert"],
div[data-testid="stVegaLiteChart"],div[data-testid="stDownloadButton"]{
animation:rise linear both;animation-timeline:view();animation-range:entry 0% entry 55%;animation-delay:0s}
.cw{animation:par linear both;animation-timeline:scroll(nearest);animation-range:0 480px}
.roots{animation:par2 linear both;animation-timeline:scroll(nearest);animation-range:0 480px}
section.main::after,[data-testid="stMain"]::after{content:"";position:fixed;left:0;top:0;width:3px;height:100vh;z-index:99;
pointer-events:none;transform-origin:top;background:linear-gradient(var(--amber),var(--sage2),transparent);
animation:prog linear both;animation-timeline:scroll(nearest)}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;scroll-behavior:auto!important}}

/* ---------- navigation: labels sit at the foot of each root */
div[data-testid="stRadio"]{margin-top:-10px}
div[data-testid="stRadio"]>div[role="radiogroup"]{display:grid;grid-template-columns:repeat(9,minmax(0,1fr));gap:0;width:100%;padding:0;
background:none;border:0;margin-bottom:22px}
div[data-testid="stRadio"] label{justify-content:center;text-align:center;padding:12px 4px 6px;margin:0;border-radius:12px;cursor:pointer}
div[data-testid="stRadio"] label>div:first-child{display:none}
div[data-testid="stRadio"] label p{color:var(--sage);font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;transition:color .25s,text-shadow .25s}
div[data-testid="stRadio"] label:hover p{color:var(--amber)}
div[data-testid="stRadio"] label:has(input:checked) p{color:var(--amber);text-shadow:0 0 14px rgba(255,179,71,.65)}
@media(max-width:900px){div[data-testid="stRadio"]>div[role="radiogroup"]{grid-template-columns:repeat(3,minmax(0,1fr))}}

/* ---------- bento grid */
.bento{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px;margin:6px 0 22px}
.b{grid-column:span 4}.s3{grid-column:span 3}.s4{grid-column:span 4}.s5{grid-column:span 5}
.s6{grid-column:span 6}.s7{grid-column:span 7}.s8{grid-column:span 8}.s12{grid-column:span 12}
@media(max-width:1000px){.b{grid-column:span 12!important}.s3,.s6{grid-column:span 6!important}}
@media(max-width:640px){.s3,.s6{grid-column:span 12!important}}
.card{position:relative;border:1px solid var(--stroke);border-radius:28px 28px 28px 8px;padding:20px 22px;overflow:hidden;
background:linear-gradient(160deg,rgba(143,169,139,.11),rgba(92,64,51,.2));backdrop-filter:blur(18px) saturate(130%);
-webkit-backdrop-filter:blur(18px) saturate(130%);transition:transform .45s cubic-bezier(.2,.7,.2,1),border-color .3s,box-shadow .45s}
.card:hover{transform:translateY(-3px);border-color:rgba(255,179,71,.45);
box-shadow:0 18px 50px -18px rgba(0,0,0,.8),0 0 42px -12px rgba(255,179,71,.3)}
.card::before{content:"";position:absolute;inset:0;pointer-events:none;background:radial-gradient(420px 150px at 15% -12%,rgba(255,179,71,.09),transparent 70%)}
.eyebrow{font-size:11.5px;letter-spacing:.09em;text-transform:uppercase;color:var(--sage);font-weight:650}
.leaf{display:inline-block;width:11px;height:11px;margin-right:8px;border-radius:0 100% 0 100%;background:linear-gradient(135deg,var(--amber),var(--sage));vertical-align:-1px}
.big{font-size:46px;font-weight:700;letter-spacing:-.035em;line-height:1.05;margin:6px 0 4px}
.h{font-size:21px;font-weight:650;letter-spacing:-.02em;margin:6px 0 6px}
.mut{color:var(--mut);font-size:13.5px;line-height:1.5}.fine{color:var(--mut);font-size:12px;line-height:1.45;margin:8px 0 0}
.mono{font-family:ui-monospace,"SF Mono","Cascadia Mono",Consolas,monospace!important;font-size:12px;color:#d8cfbd;word-break:break-word}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px}
.brand{display:flex;align-items:center;gap:14px;margin-bottom:6px}.brand .grow{flex:1}
.logo{width:42px;height:42px;border-radius:0 70% 0 70%;display:grid;place-items:center;font-weight:800;font-size:19px;color:#1b130d;
background:linear-gradient(135deg,var(--amber),var(--sage));box-shadow:0 8px 26px -8px rgba(255,179,71,.8)}
.bt{font-size:24px;font-weight:700;letter-spacing:-.03em}.bt span{color:var(--sage);font-weight:500}
.ph{font-size:34px;font-weight:700;letter-spacing:-.035em;margin:2px 0 2px}.ph.sm{font-size:22px;margin-top:10px}
.hero{font-size:clamp(34px,5vw,60px);font-weight:750;letter-spacing:-.045em;line-height:1.03;margin:8px 0 12px;
background:linear-gradient(180deg,#fff7e6,#b9a98c);-webkit-background-clip:text;background-clip:text;color:transparent}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:650;
color:var(--c);background:color-mix(in srgb,var(--c) 15%,transparent);border:1px solid color-mix(in srgb,var(--c) 38%,transparent)}
.dot{width:7px;height:7px;border-radius:50%;background:var(--c);display:inline-block}
.chip{display:inline-flex;gap:6px;align-items:center;padding:5px 11px;border-radius:12px;background:rgba(143,169,139,.1);
border:1px solid var(--stroke);font-size:12.5px;margin:0 6px 6px 0}
.note{padding:11px 14px;border-radius:14px;margin:8px 0;font-size:13px;line-height:1.45;color:#ffe2b0;
background:rgba(255,179,71,.09);border:1px solid rgba(255,179,71,.3)}
.meter{height:6px;border-radius:99px;background:rgba(255,255,255,.08);overflow:hidden;margin-top:6px}
.meter>i{display:block;height:100%;border-radius:99px;animation:grow 1.2s cubic-bezier(.2,.7,.2,1) both;
background:linear-gradient(90deg,var(--c),color-mix(in srgb,var(--c) 55%,#fff))}
.ring{--p:50;width:62px;height:62px;border-radius:50%;flex:none;display:grid;place-items:center;
background:conic-gradient(var(--c) calc(var(--p)*1%),rgba(255,255,255,.08) 0)}
.ring::after{content:attr(data-v);width:48px;height:48px;border-radius:50%;background:#1c1510;display:grid;place-items:center;font-weight:700;font-size:14px}
.ep{display:flex;gap:18px;align-items:center;margin-top:14px;padding:14px 16px;border-radius:18px;background:rgba(0,0,0,.18);border:1px solid var(--stroke)}
.epv{font-size:22px;font-weight:700;letter-spacing:-.02em}
.hosts{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:8px;margin-top:10px}
.host{padding:10px 12px;border-radius:14px;background:rgba(0,0,0,.16);border:1px solid color-mix(in srgb,var(--c) 45%,transparent)}
.host b{display:block;font-size:13px}.host small{color:var(--mut);display:block}.host .nt{color:var(--amber);font-size:11px}
.rk{display:flex;gap:12px;align-items:center;margin:12px 0}
.rn{width:30px;height:30px;border-radius:10px;display:grid;place-items:center;font-weight:700;background:rgba(255,179,71,.16);color:var(--amber)}
.rt{display:flex;justify-content:space-between;font-size:14px}.rt span{color:var(--mut)}
.stage{padding:9px 12px;border-radius:14px;margin:7px 0;background:color-mix(in srgb,var(--c) 12%,transparent);border:1px solid color-mix(in srgb,var(--c) 40%,transparent)}
.stage b{display:block;font-size:13.5px}.stage.inf,.tl-i.inf,.kc .t.inf{border-style:dashed}
.kc{display:flex;flex-wrap:wrap;gap:8px}
.kc .t{padding:9px 14px;border-radius:14px;border:1px dashed var(--stroke);color:var(--mut);font-size:12.5px}
.kc .t.on{color:var(--txt);border:1px solid color-mix(in srgb,var(--c) 70%,transparent);background:color-mix(in srgb,var(--c) 16%,transparent)}
.kc .t b{margin-left:6px}
.tl{position:relative;padding-left:26px;max-height:680px;overflow:auto;padding-right:6px}
.tl::before{content:"";position:absolute;left:8px;top:6px;bottom:6px;width:2px;background:linear-gradient(var(--amber),var(--sage2));opacity:.5}
.tl-i{position:relative;margin:0 0 14px;padding:14px 16px;border-radius:18px;background:rgba(0,0,0,.16);border:1px solid var(--stroke)}
.tl-i::before{content:"";position:absolute;left:-24px;top:20px;width:12px;height:12px;border-radius:50%;background:var(--c);
box-shadow:0 0 0 4px color-mix(in srgb,var(--c) 25%,transparent)}
.tl-top{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px}.tl-t{font-weight:650;margin-bottom:3px}
.arrow{display:flex;align-items:center;gap:10px;font-size:18px;font-weight:700;letter-spacing:-.02em;flex-wrap:wrap}.arrow i{color:var(--amber);font-style:normal}
details.ev{margin-top:10px}details.ev>summary{cursor:pointer;color:var(--amber);font-size:13px;font-weight:600;list-style:none}
details.ev>summary::-webkit-details-marker{display:none}details.ev[open]>summary{margin-bottom:8px}
.tbl{width:100%;border-collapse:collapse;font-size:12.5px}.tbl th{text-align:left;color:var(--sage);font-weight:600;padding:6px 8px;border-bottom:1px solid var(--stroke)}
.tbl td{padding:6px 8px;border-bottom:1px solid rgba(255,255,255,.05);vertical-align:top}
.foot{color:var(--mut);font-size:12px;text-align:center;margin-top:36px}

/* ---------- native widgets */
div[data-testid="stDataFrame"]{border:1px solid var(--stroke);border-radius:18px;overflow:hidden}
div[data-testid="stExpander"]{border:1px solid var(--stroke);border-radius:18px;background:rgba(143,169,139,.06)}
.stButton>button,.stDownloadButton>button{border-radius:12px;border:1px solid var(--stroke);background:rgba(143,169,139,.14);color:var(--txt);
padding:.5rem 1rem;transition:background .25s,border-color .25s,transform .25s,box-shadow .25s}
.stButton>button:hover,.stDownloadButton>button:hover{background:rgba(255,179,71,.16);border-color:rgba(255,179,71,.55);transform:translateY(-1px);box-shadow:0 0 22px -6px rgba(255,179,71,.5)}
.stButton>button[kind="primary"]{background:linear-gradient(135deg,#ffc15e,#f5a524);border-color:transparent;color:#201208;font-weight:650}
.stApp iframe{border-radius:18px}
"""


# --------------------------------------------------------------------------- html helpers
def E(x) -> str:
    """Escape anything that came from telemetry before it goes into HTML."""
    return html.escape("" if x is None else str(x), quote=True)


def show(markup: str) -> None:
    # Collapsing whitespace keeps the markup a single HTML block (blank lines / 4-space indents would
    # otherwise switch Streamlit's markdown parser into code-block mode).
    st.markdown(" ".join(markup.split()), unsafe_allow_html=True)


def pill(text, color) -> str:
    return f'<span class="pill" style="--c:{color}"><i class="dot"></i>{E(text)}</span>'


def meter(frac, color=SAGE) -> str:
    w = max(0.0, min(1.0, float(frac or 0))) * 100
    return f'<div class="meter" style="--c:{color}"><i style="width:{w:.0f}%"></i></div>'


def card(inner: str, cls: str = "s4", i: int = 0) -> str:
    return f'<div class="card b {cls} reveal" style="--i:{min(i, 6)}">{inner}</div>'


def kpi(label, value, sub="", color="#f2ede3", cls="s3", i=0) -> str:
    return card(f'<div class="eyebrow">{E(label)}</div><div class="big" style="color:{color}">{E(value)}</div>'
                f'<div class="mut">{E(sub)}</div>', cls, i)


def bento(*cards: str) -> None:
    show('<div class="bento">' + "".join(cards) + "</div>")


def head(title: str, sub: str = "", level: int = 1) -> None:
    """Section header. Level 1 carries the 'Root NN / 09' tag; level 2 is a smaller sub-heading."""
    tag = ""
    if level == 1:
        nav = st.session_state.get("nav", PAGES[0])
        idx = PAGES.index(nav) + 1 if nav in PAGES else 0
        tag = f'<div class="eyebrow"><i class="leaf"></i>Root {idx:02d} / {len(PAGES):02d}</div>' if idx else ""
    show(f'<div class="reveal">{tag}<div class="ph{" sm" if level == 2 else ""}">{E(title)}</div>'
         f'<div class="mut" style="margin-bottom:14px">{E(sub)}</div></div>')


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
        st.altair_chart(c, width="stretch")
    except Exception:
        st.altair_chart(c, use_container_width=True)


# --------------------------------------------------------------------------- analysis (cached)
@st.cache_resource(show_spinner="Analysing telemetry...", max_entries=8)
def _analyse(kind: str, files: tuple, assets, cfg_json: str):
    cfg = Config.from_dict(json.loads(cfg_json))
    if kind == "sample":
        return analyze_directory(SAMPLE_DIR, cfg)
    return analyze_files(list(files), assets, cfg)


def _valid_tz(name: str, label: str) -> str:
    try:
        ZoneInfo(name)
        return name
    except Exception:
        st.error(f"Unknown time zone '{name}' for {label}; using UTC.")
        return "UTC"


def sidebar() -> Config:
    sb = st.sidebar
    sb.markdown("### Data")
    if sb.button("Load synthetic sample", key="sb_sample"):
        st.session_state["inputs"] = ("sample", (), None)
        st.session_state["source"] = "Synthetic sample (fictional data)"
    files = sb.file_uploader("Telemetry (CSV / JSON / JSONL)", type=["csv", "json", "jsonl"],
                             accept_multiple_files=True)
    assets = sb.file_uploader("Asset inventory (optional CSV)", type=["csv"],
                              help="Columns: host_id, ip, role, criticality")
    if sb.button("Analyse uploaded files", key="sb_go", disabled=not files):
        st.session_state["inputs"] = ("files", tuple((f.name, f.getvalue()) for f in files),
                                      assets.getvalue() if assets else None)
        st.session_state["source"] = f"{len(files)} uploaded file(s)"

    sb.markdown("### Settings")
    cfg = Config()
    with sb.expander("Thresholds and windows", expanded=False):
        cfg.assume_tz = _valid_tz(st.text_input("Time zone for naive timestamps", cfg.assume_tz), "naive timestamps")
        cfg.business_tz = _valid_tz(st.text_input("Business time zone", cfg.business_tz), "business hours")
        cfg.correlation_window_s = int(st.number_input("Auth/network correlation window (s)", 10, 3600, cfg.correlation_window_s))
        cfg.remote_exec_window_s = int(st.number_input("Follow-up process window (s)", 10, 3600, cfg.remote_exec_window_s))
        cfg.alert_threshold = st.slider("Lateral alert threshold", 0.1, 0.95, cfg.alert_threshold, 0.05)
        cfg.confirm_threshold = st.slider("Confirmation threshold", 0.3, 0.99, cfg.confirm_threshold, 0.05)
        if cfg.confirm_threshold < cfg.alert_threshold:
            cfg.confirm_threshold = cfg.alert_threshold
            st.caption("Confirmation threshold raised to match the alert threshold.")
        cfg.baseline_min_hours = st.number_input("Baseline duration (h)", 1.0, 720.0, float(cfg.baseline_min_hours))
        cfg.large_transfer_bytes = int(st.number_input("Large transfer (MB)", 1, 10000,
                                                       cfg.large_transfer_bytes // 1_000_000)) * 1_000_000
        cfg.risk_top_n = int(st.number_input("Show top-N next targets", 1, 20, cfg.risk_top_n))
    with sb.expander("Detection tuning", expanded=False):
        st.caption("Defaults keep the evaluated behaviour; change them to experiment.")
        if st.checkbox("Treat weekends as off-hours", False):
            cfg.business_days = (0, 1, 2, 3, 4)
        cfg.infrastructure_port_factor = st.slider("Routine infrastructure traffic factor", 0.0, 1.0,
                                                   cfg.infrastructure_port_factor, 0.05)
        cfg.suspected_only_incidents = st.checkbox("Include suspected-only incidents", value=cfg.suspected_only_incidents)
        cfg.allow_cdn_fallback = st.checkbox("Allow public CDN fallback for graphs", value=cfg.allow_cdn_fallback)
    sb.caption("Settings re-run the analysis automatically.")
    return cfg


# --------------------------------------------------------------------------- shell
def header(res) -> None:
    right = ""
    if res is not None:
        right = (pill(st.session_state.get("source", "data loaded"), SAGE) + " "
                 + pill(f"{len(res.events):,} events", AMBER))
    show(f'<div class="brand reveal"><div class="logo">T</div><div><div class="bt">TraceX <span>SOC</span></div>'
         f'<div class="mut">Every trace has a root. Multi-stage attack reconstruction and lateral-movement forecasting.</div></div>'
         f'<div class="grow"></div><div>{right}</div></div>')


def landing() -> None:
    show('<div class="card reveal" style="padding:40px 38px;margin:6px 0 14px">'
         '<div class="eyebrow"><i class="leaf"></i>Local prototype</div>'
         '<div class="hero">Follow every root<br>back to the trunk.</div>'
         '<div class="mut" style="max-width:660px;font-size:16px">A banyan grows by dropping roots from its branches. TraceX '
         'works the same way: fragmented authentication, DNS, process and network telemetry hang from one canopy, and each '
         'root below leads to a different part of the story: where it started, how it moved, and where it may go next.</div></div>')
    feats = [("Overview", "The whole canopy at a glance: incidents, hosts, next targets and telemetry health."),
             ("Incidents", "Reconstructed timeline per incident, with observed and inferred steps clearly marked."),
             ("Graph", "Interactive attack graph. Click any host or edge to see the evidence behind it."),
             ("Lateral movement", "Explainable additive scoring. Benign remote logons stay below the line, listed for audit."),
             ("Next targets", "A ranked, factor-by-factor risk index. A heuristic, not a probability."),
             ("ATT&CK", "Versioned rules. Every technique is labelled observed or inferred."),
             ("Events", "Normalised telemetry with filters, search and the raw record behind every row."),
             ("Report", "Markdown and JSON export, plus optional SQLite persistence."),
             ("Data quality", "What was ingested and what was wrong with it. Records are flagged, never dropped.")]
    bento(*[card(f'<div class="eyebrow"><i class="leaf"></i>Root {n + 1:02d}</div><div class="h">{E(t)}</div><div class="mut">{E(d)}</div>',
                 "s4", n) for n, (t, d) in enumerate(feats)])
    if st.button("Load synthetic sample", type="primary", key="landing_sample"):
        st.session_state["inputs"] = ("sample", (), None)
        st.session_state["source"] = "Synthetic sample (fictional data)"
        st.rerun()
    st.caption("Or upload your own CSV / JSON telemetry from the sidebar.")


# --------------------------------------------------------------------------- pages
def incident_card(inc, cls: str, i: int) -> str:
    ep = inc.entry_point
    att = "".join(f'<span class="chip">{E(t["host"])}</span>' for t in inc.attempted_targets)
    att_html = (f'<div class="eyebrow" style="margin-top:14px">Attempted, not achieved</div><div style="margin-top:6px">{att}</div>'
                if att else "")
    return card(
        f'<div class="row"><div class="eyebrow">Incident</div>{pill(inc.severity.upper(), SEV_COLOR.get(inc.severity, "#a79d8b"))}</div>'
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
    head("Overview", "The whole canopy at a glance.")
    bento(kpi("Events analysed", f"{len(res.events):,}", f"from {len(res.file_summaries)} file(s)", i=0),
          kpi("Incidents", len(res.incidents), "multi-host attack chains", AMBER if res.incidents else SAGE, i=1),
          kpi("Lateral alerts", n_alert, f"plus {n_fail} failed-logon attempt(s)", i=2),
          kpi("Compromised hosts", conf + prob, f"{conf} confirmed \u00B7 {prob} probable",
              "#e4685a" if conf else (AMBER if prob else SAGE), i=3))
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
                       f'<b>{E(r["host_id"])}</b><span>{r["score"]:.2f}</span></div>{meter(r["score"], AMBER)}</div></div>'
                       for r in first.risk_ranking[:3])
    targets = card('<div class="eyebrow">Likely next targets</div>' + (rows or '<div class="mut" style="margin-top:8px">No ranked candidates.</div>')
                   + '<div class="fine">Relative index, not a probability.</div>', "s4", 0)
    chips = ""
    if first:
        for s in first.stages:
            chips += (f'<span class="chip" style="border-style:{"dashed" if s["status"] == "inferred" else "solid"}">'
                      f'<i class="dot" style="--c:{TACTIC_COLORS.get(s["tactic"], SAGE)}"></i>{E(s["tactic"])}</span>')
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
    c = TACTIC_COLORS.get(e["tactic"], SAGE)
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
                c = TACTIC_COLORS.get(s["tactic"], SAGE)
                techs = ", ".join(E(t["id"] or "tactic-level") for t in s["techniques"])
                st_html += (f'<div class="stage{" inf" if s["status"] == "inferred" else ""}" style="--c:{c}"><b>{E(s["tactic"])}</b>'
                            f'<span class="mut">{techs} &middot; {E(", ".join(s["hosts"]))}</span></div>')
            bento(card('<div class="eyebrow">ATT&amp;CK stages</div><div style="margin-top:8px">' + st_html + "</div>", "s12"))
            try:
                import altair as alt
                cdf = pd.DataFrame([dict(time=e["timestamp"], host=e["host"], tactic=e["tactic"], status=e["status"])
                                    for e in inc.timeline])
                chart(alt.Chart(cdf).mark_circle(size=130).encode(
                    x="time:T", y=alt.Y("host:N", sort=None),
                    color=alt.Color("tactic:N", scale=alt.Scale(domain=list(TACTIC_COLORS), range=list(TACTIC_COLORS.values()))),
                    shape="status:N", tooltip=["time", "host", "tactic", "status"]).properties(height=240))
            except Exception:
                st.caption("(altair not available - timeline list only)")


def _dark_graph(src: str) -> str:
    css = ("body{background:#120e0b;color:#f2ede3}#net{background:#17110d;border-color:rgba(214,190,160,.18)}"
           "#side{background:#1d1611;border-color:rgba(214,190,160,.18);color:#f2ede3}td,th{border-color:rgba(214,190,160,.12)}"
           "code{background:rgba(255,255,255,.1)}.warn{color:#ffb347}")
    src = src.replace("</style>", css + "</style>", 1)
    return src.replace("font:{size:11,align:'middle'}", "font:{size:11,align:'middle',color:'#d8cfbd',strokeWidth:0}")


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
    page = render_html(G, 640, allow_cdn_fallback=res.cfg.allow_cdn_fallback)   # no unpinned CDN script unless allowed
    components.html(_dark_graph(page), height=660, scrolling=False)


def alert_card(a, i: int) -> str:
    c = SEV_COLOR.get(a.severity, "#a79d8b")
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
        f'<div style="margin:12px 0 8px">{pill(a.severity, c)} {pill(a.outcome.replace("_", " "), STATUS_COLOR.get(a.outcome, "#a79d8b"))} '
        f'{pill(a.evidence_status, STATUS_COLOR.get(a.evidence_status, "#a79d8b"))}</div>'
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
    head("Evaluated and suppressed", f"Remote relationships below the {res.cfg.alert_threshold:.2f} alert threshold, shown for transparency.", level=2)
    if res.lateral.suppressed:
        table(pd.DataFrame([dict(src=s.src_host, dst=s.dst_host, user=s.user, score=round(s.score, 2), records=s.count,
                                 signals=", ".join(s.signals), first=iso(s.first), last=iso(s.last))
                            for s in res.lateral.suppressed]))
    else:
        st.caption("Nothing was suppressed.")


def target_card(r: dict, i: int) -> str:
    rows = "".join(
        f'<tr><td>{E(f["label"])}{"" if f["available"] else " (n/a)"}</td><td>{f["weight"]}</td><td>{f["value"]}</td>'
        f'<td style="min-width:90px">{meter(f["contribution"] / max(r["score"], 0.01), AMBER)}</td><td>{E(f["detail"])}</td></tr>'
        for f in r["factors"])
    notes = "".join(f'<div class="note">{E(n)}</div>' for n in r["notes"])
    crit = f' &middot; criticality {E(r["criticality"])}/5' if r["criticality"] is not None else ""
    return card(
        f'<div class="row"><div style="display:flex;gap:12px;align-items:center"><div class="rn">{r["rank"]}</div><div>'
        f'<div class="arrow">{E(r["host_id"])}</div><div class="mut">{E(r["role"])}{crit}</div></div></div>'
        f'<div class="ring" style="--p:{r["score"] * 100:.0f};--c:{AMBER}" data-v="{r["score"]:.2f}"></div></div>'
        f'<div style="margin:10px 0">{pill(r["label"], AMBER)}</div>{notes}'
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
        cells += f'<div class="{cls}" style="--c:{TACTIC_COLORS.get(t, SAGE)}">{E(t)}{extra}</div>'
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
    if c[2].button("Save analysis to SQLite (tracex.db)",
                   help="Stores raw events unencrypted in tracex.db in the working directory."):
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
          kpi("Flagged events", f"{sum(f['flagged_events'] for f in fs):,}", "kept, with quality flags", "#d9c45f", i=2),
          kpi("Errors / warnings", f"{sum(f['errors'] for f in fs)} / {sum(f['warnings'] for f in fs)}", i=3))
    if fs:
        table(pd.DataFrame(fs))
    head("Problems found while ingesting", "Records are kept and flagged, never dropped.", level=2)
    if res.ingest_errors:
        df = pd.DataFrame([vars(e) for e in res.ingest_errors])
        sev = st.multiselect("Severity", sorted(df["severity"].unique()), default=sorted(df["severity"].unique()))
        table(df[df["severity"].isin(sev)])
    else:
        st.success("No ingestion problems.")


# --------------------------------------------------------------------------- main
def main() -> None:
    show(f"<style>{THEME_CSS}{_HOVER_CSS}</style>")
    cfg = sidebar()
    res = None
    inputs = st.session_state.get("inputs")
    if inputs:
        kind, files, assets = inputs
        try:
            res = _analyse(kind, files, assets, json.dumps(cfg.to_dict(), sort_keys=True))
        except Exception as exc:  # surface the problem instead of a stack trace
            st.error(f"Analysis failed: {exc}")
    header(res)
    active = st.session_state.get("nav", PAGES[0]) if res is not None else None
    show(tree_html(active))
    page = st.radio("Section", PAGES, horizontal=True, label_visibility="collapsed", key="nav", disabled=res is None)
    if res is None:
        landing()
        return
    {"Overview": page_overview, "Incidents": page_incidents, "Graph": page_graph,
     "Lateral movement": page_lateral, "Next targets": page_targets, "ATT&CK": page_attack,
     "Events": page_events, "Report": page_report, "Data quality": page_quality}[page](res)
    show('<div class="foot">Local prototype. Not a SIEM integration; the next-target index is a heuristic, not a calibrated probability.</div>')


main()
