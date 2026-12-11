"""TraceX design system.

Visual identity lives in two places only:
* ``style.css``  - every rule for the app shell, atmosphere, layout primitives, widgets and the mission console.
* this module    - the colour palette as data, plus helpers that re-skin things CSS cannot reach
                   (Altair charts, the self-contained vis-network page, legacy colour literals in HTML fragments).

``theme_css()`` re-reads the stylesheet on every run, so editing style.css only needs a browser refresh.
"""
from __future__ import annotations

from pathlib import Path

PALETTE = {
    "bg": "#03060d", "surface": "#0a1324", "raised": "#101b32",
    "cyan": "#63e6f2", "blue": "#527bff", "violet": "#8b7bff", "teal": "#5fe3d0",
    "text": "#eef3fb", "muted": "#8fa0b8",
    "critical": "#ff5d73", "high": "#ff9f5a", "medium": "#e8c46a", "low": "#5fe3d0", "info": "#8fa0b8",
}

# legacy colour literal -> palette (applied to every HTML fragment app.py emits)
REMAP = {"#ff6257": "#ff5d73", "#ff453a": "#ff5d73", "#e0ad58": "#ff9f5a", "#ff9f0a": "#ff9f5a",
         "#f0c66f": "#e8c46a", "#ffd60a": "#e8c46a", "#a8bd91": "#5fe3d0", "#30d158": "#5fe3d0",
         "#b5ad9e": "#8fa0b8", "#8e8e93": "#8fa0b8", "#898579": "#5f6f88", "#f5f5f7": "#eef3fb",
         "#f0b653": "#c3cedd", "#71866a": "#527bff"}

TACTIC_COLORS = ("#63e6f2", "#527bff", "#8b7bff", "#5fe3d0", "#c3cedd", "#7fb2ff", "#b49bff",
                 "#3fc7d4", "#e8c46a", "#6f8cff", "#9be8dd", "#a58bff", "#4aa8ff", "#d7e0ff")

_CSS = Path(__file__).with_name("style.css")


def theme_css() -> str:
    """The product stylesheet (re-read each run so edits show up on refresh)."""
    return _CSS.read_text(encoding="utf-8")


def recolor(markup: str) -> str:
    for old, new in REMAP.items():
        markup = markup.replace(old, new)
    return markup


def style_chart(c):
    """Give an Altair chart the product look (transparent, muted axes, palette ramp)."""
    grid, mut = "rgba(140,175,235,.14)", "#8fa0b8"
    return (c.configure(background="transparent").configure_view(stroke=None)
            .configure_axis(labelColor=mut, titleColor=mut, gridColor=grid, domainColor="rgba(140,175,235,.3)",
                            tickColor="rgba(140,175,235,.3)", labelFont="Inter, Segoe UI, sans-serif")
            .configure_legend(labelColor="#c3cedd", titleColor=mut)
            .configure_range(category=list(TACTIC_COLORS)))


_GRAPH_MAP = {"#d62728": "#ff5d73", "#ff7f0e": "#ff9f5a", "#e6b800": "#e8c46a", "#9467bd": "#8b7bff",
              "#8c564b": "#7f8aa3", "#9aa0a6": "#5f6f88", "#c8ccd0": "#8fa0b8"}


def graph_theme(src: str) -> str:
    """Re-skin the self-contained vis-network page without touching tracex/graph.py."""
    for old, new in _GRAPH_MAP.items():
        src = src.replace(old, new)
    css = ("body{background:transparent;color:#eef3fb;font-family:Inter,'Segoe UI',system-ui,sans-serif}"
           "#net{background:radial-gradient(60% 60% at 50% 45%,rgba(82,123,255,.12),rgba(3,6,13,.6) 75%);"
           "border:1px solid rgba(140,175,235,.14);border-radius:14px 0 0 14px}"
           "#side{background:rgba(10,19,36,.9);border:1px solid rgba(140,175,235,.14);border-left:0;border-radius:0 14px 14px 0;color:#eef3fb}"
           "td,th{border-color:rgba(140,175,235,.16)}code{background:rgba(99,230,242,.12);color:#9ff0f7}"
           ".warn{color:#e8c46a}hr{border:0;border-top:1px solid rgba(140,175,235,.18)}h4{letter-spacing:.02em}")
    src = src.replace("</style>", css + "</style>", 1).replace("border:'#333'", "border:'#0a1324'")
    return src.replace("font:{size:11,align:'middle'}", "font:{size:11,align:'middle',color:'#8fa0b8',strokeWidth:0}")
