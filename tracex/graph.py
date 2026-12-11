"""Attack graph: NetworkX model + self-contained interactive HTML (vis-network).

Visual encoding (also shown in the in-page legend)
* node colour  - confirmed (red), probable (orange), suspected (amber), predicted next target (purple,
                 sized by relative risk index), no evidence (grey)
* edge style   - solid = observed in telemetry, dashed = inferred, dotted = predicted (not an event)
* thin grey    - ordinary communication (optional toggle)
Clicking a node or edge shows the evidence behind it. Nothing in the graph is drawn without a source
record or an explicit "predicted" label.
"""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Dict, List, Optional

import networkx as nx

from .util import iso

COLORS = {"confirmed": "#d62728", "probable": "#ff7f0e", "suspected": "#e6b800",
          "predicted": "#9467bd", "no_evidence": "#9aa0a6", "attempted": "#8c564b"}
VIS_CDN = "https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"


def _port_text(ports) -> str:
    return ", ".join(f"tcp/{p}" for p in sorted(ports)[:4]) if ports else ""


def build_graph(result, incident=None, include_comms: bool = True, include_predictions: bool = True,
                top_n: Optional[int] = None) -> nx.MultiDiGraph:
    """Build the attack graph for one incident (or all incidents when ``incident`` is None)."""
    G = nx.MultiDiGraph()
    hs = result.host_status
    incs = [incident] if incident else result.incidents
    hosts = {h for i in incs for h in i.hosts}
    alert_ids = {a for i in incs for a in i.alert_ids}
    ranking = [r for i in incs for r in i.risk_ranking][: (top_n or result.cfg.risk_top_n)]
    for r in ranking:
        hosts.add(r["host_id"])
    attempted = {a.dst_host for a in result.alerts if a.alert_id in alert_ids and a.outcome == "attempt_failed"}
    hosts |= attempted
    pred = {r["host_id"]: r for r in ranking} if include_predictions else {}

    for h in sorted(hosts):
        s = hs.get(h)
        status = s.status if s else "no_evidence"
        ev = list(s.evidence) if s else []
        r = pred.get(h)
        is_pred = r is not None and status in ("no_evidence", "suspected")
        G.add_node(h, status=status, predicted=is_pred, role=s.role if s else "unknown",
                   criticality=s.criticality if s else None, has_telemetry=s.has_telemetry if s else False,
                   first_evidence=iso(s.first_evidence) if s and s.first_evidence else None,
                   evidence=ev, notes=list(s.notes) if s else [], score=r["score"] if r else None,
                   rank=r["rank"] if r else None, factors=r["factors"] if r else [],
                   attempted=h in attempted)

    for a in result.alerts:
        if a.alert_id not in alert_ids or a.src_host not in G or a.dst_host not in G:
            continue
        failed = a.outcome == "attempt_failed"
        G.add_edge(a.src_host, a.dst_host, key=a.alert_id, kind="attempted" if failed else "lateral",
                   evidence_status=a.evidence_status, label=a.alert_id, severity=a.severity, score=a.score,
                   timestamp=iso(a.timestamp), user=a.user, explanation=a.explanation, ports=sorted(a.ports),
                   signals=a.signals, event_ids=a.supporting_event_ids[:40], gaps=a.telemetry_gaps,
                   title=f"{a.alert_id} {a.src_host} -> {a.dst_host}")

    if include_comms:
        for r in result.ctx.rels("NET_CONNECTION"):
            if r.src in G and r.dst in G and not G.has_edge(r.src, r.dst):
                if not any(d["kind"] != "comm" for d in (G.get_edge_data(r.src, r.dst) or {}).values()):
                    G.add_edge(r.src, r.dst, key=r.rel_id, kind="comm", evidence_status="observed",
                               label="", timestamp=iso(r.timestamp), user=None,
                               explanation="; ".join(r.reasons[:2]), ports=[], signals=[],
                               event_ids=r.event_ids[:20], gaps=[], title=f"communication {r.src} -> {r.dst}")

    for r in ranking if include_predictions else []:
        c = r["host_id"]
        for src in r.get("top_sources", []):
            if src in G and c in G:
                G.add_edge(src, c, key=f"PRED-{src}-{c}", kind="predicted", evidence_status="predicted",
                           label=f"risk {r['score']:.2f}", timestamp=None, user=None, score=r["score"],
                           explanation=f"Predicted (not observed): {src} has connectivity to {c}. "
                                       f"Relative risk index {r['score']:.2f} - not a probability.",
                           ports=[], signals=[], event_ids=[], gaps=[], title=f"predicted {src} -> {c}")
    return G


def graph_to_dict(G: nx.MultiDiGraph) -> dict:
    nodes, edges = [], []
    for n, d in G.nodes(data=True):
        key = "predicted" if d.get("predicted") else d["status"]
        if d.get("attempted") and key == "no_evidence":
            key = "attempted"
        size = 22 + (28 * d["score"] if d.get("score") else 0)
        nodes.append(dict(id=n, label=n, color=COLORS[key], size=size, kind=key, data=d,
                          shape="dot" if d.get("predicted") else
                          "box" if d.get("role") in ("workstation", "unknown") else "database"
                          if d.get("role") == "database" else "box",
                          borderDashes=[4, 4] if not d.get("has_telemetry") else False))
    for i, (u, v, k, d) in enumerate(G.edges(keys=True, data=True)):
        dashes = {"lateral": d["evidence_status"] == "inferred", "attempted": True, "predicted": [2, 6],
                  "comm": False}[d["kind"]]
        if d["kind"] == "lateral" and d["evidence_status"] == "inferred":
            dashes = [8, 6]
        elif dashes is True:
            dashes = [8, 6]
        color = {"lateral": COLORS["confirmed"], "attempted": COLORS["attempted"],
                 "predicted": COLORS["predicted"], "comm": "#c8ccd0"}[d["kind"]]
        edges.append(dict(id=f"e{i}", **{"from": u}, to=v, label=d.get("label", ""), dashes=dashes,
                          width=1 if d["kind"] == "comm" else 3, color=color, kind=d["kind"], data=d, arrows="to"))
    return dict(nodes=nodes, edges=edges)


_JS_INLINE_CACHE: Optional[str] = None


def _vis_script_tag(inline: bool, allow_cdn_fallback: bool = True) -> str:
    """Inline vis-network from the pyvis package when installed (works offline), else use the CDN."""
    global _JS_INLINE_CACHE
    if inline:
        try:
            import pyvis  # type: ignore
            p = Path(pyvis.__file__).parent / "templates" / "lib" / "vis-9.1.2" / "vis-network.min.js"
            if not p.exists():
                cands = list(Path(pyvis.__file__).parent.rglob("vis-network.min.js"))
                p = cands[0] if cands else p
            if p.exists():
                return "<script>" + p.read_text(encoding="utf-8") + "</script>"
        except Exception:
            pass
    return f'<script src="{VIS_CDN}"></script>' if allow_cdn_fallback else ""


PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>TraceX attack graph</title>
<style>
body{margin:0;font-family:system-ui,Segoe UI,Arial,sans-serif;color:#222}
#wrap{display:flex;height:__H__px}#net{flex:1;border:1px solid #ddd}
#side{width:340px;overflow:auto;padding:10px;border:1px solid #ddd;border-left:0;font-size:13px;background:#fafafa}
.leg span.dot{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:5px}
.leg div{margin:2px 0}.sw{display:inline-block;width:30px;border-top:3px solid #555;margin-right:5px;vertical-align:middle}
h4{margin:6px 0 4px}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #eee;padding:2px 4px;text-align:left;font-size:12px}
code{background:#eee;padding:0 3px}.warn{color:#8a4b00}
</style></head><body><div id="wrap"><div id="net"></div><div id="side">
<div class="leg"><b>Legend</b>
<div><span class="dot" style="background:#d62728"></span>Confirmed compromise</div>
<div><span class="dot" style="background:#ff7f0e"></span>Probable (inferred hop)</div>
<div><span class="dot" style="background:#e6b800"></span>Suspected (weak evidence)</div>
<div><span class="dot" style="background:#9467bd"></span>Predicted next target (size = risk index)</div>
<div><span class="dot" style="background:#8c564b"></span>Attempted only (failed logons)</div>
<div><span class="dot" style="background:#9aa0a6"></span>No evidence</div>
<div><span class="sw"></span>observed &nbsp; <span class="sw" style="border-top-style:dashed"></span>inferred &nbsp;
<span class="sw" style="border-top-style:dotted"></span>predicted</div>
<div>Dashed node border = host sent no telemetry.</div>
<label><input type="checkbox" id="comm" checked> show ordinary communication</label></div><hr>
<div id="detail"><i>Click a host or edge to see its evidence.</i></div></div></div>
__VIS__
<script>
if(typeof vis==='undefined'){console.warn('vis-network unavailable');}else{
const DATA=__DATA__;
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
const nodes=new vis.DataSet(DATA.nodes.map(n=>({id:n.id,label:n.label,color:{background:n.color,border:'#333'},
 size:n.size,shape:n.shape,font:{color:'#fff',size:n.kind==='predicted'?Math.max(14,Math.round(n.size*.55)):14},
 shapeProperties:{borderDashes:n.borderDashes}, margin:8})));
const edges=new vis.DataSet(DATA.edges.map(e=>({id:e.id,from:e.from,to:e.to,label:e.label,dashes:e.dashes,
 width:e.width,color:{color:e.color},arrows:'to',font:{size:11,align:'middle'},smooth:{type:'curvedCW',roundness:0.15}})));
const net=new vis.Network(document.getElementById('net'),{nodes,edges},
 {physics:{stabilization:{iterations:150},barnesHut:{springLength:180}},interaction:{hover:true}});
document.getElementById('comm').onchange=function(){
 edges.update(DATA.edges.filter(e=>e.kind==='comm').map(e=>({id:e.id,hidden:!this.checked})));};
const NODE={},EDGE={};DATA.nodes.forEach(n=>NODE[n.id]=n);DATA.edges.forEach(e=>EDGE[e.id]=e);
function showNode(n){const d=n.data;let h='<h4>'+esc(n.id)+'</h4><div>Status: <b>'+esc(d.predicted?'predicted next target (not confirmed)':d.status)+'</b>'+
 ' &middot; role '+esc(d.role)+(d.criticality!=null?' &middot; criticality '+d.criticality+'/5':'')+'</div>';
 if(d.first_evidence)h+='<div>First evidence: '+esc(d.first_evidence)+'</div>';
 if(!d.has_telemetry)h+='<div class="warn">No telemetry from this host: compromise can be neither confirmed nor excluded.</div>';
 if(d.score!=null){h+='<h4>Relative risk index '+d.score.toFixed(3)+' (rank '+d.rank+')</h4><div class="warn">Not a probability.</div><table><tr><th>factor</th><th>wt</th><th>value</th><th>contrib</th></tr>';
  d.factors.forEach(f=>{h+='<tr><td title="'+esc(f.detail)+'">'+esc(f.label)+(f.available?'':' (n/a)')+'</td><td>'+f.weight+'</td><td>'+f.value+'</td><td>'+f.contribution+'</td></tr>';});
  h+='</table>';d.factors.forEach(f=>{h+='<div>&bull; '+esc(f.detail)+'</div>';});}
 if(d.evidence.length){h+='<h4>Evidence</h4>';d.evidence.slice(0,12).forEach(x=>h+='<div>&bull; '+esc(x)+'</div>');}
 if(d.notes.length){h+='<h4>Notes</h4>';d.notes.forEach(x=>h+='<div>&bull; '+esc(x)+'</div>');}
 return h;}
function showEdge(e){const d=e.data;let h='<h4>'+esc(d.title)+'</h4><div>Type: <b>'+esc(e.kind)+'</b> ('+esc(d.evidence_status)+')'+
 (d.timestamp?' &middot; '+esc(d.timestamp):'')+(d.user?' &middot; account <code>'+esc(d.user)+'</code>':'')+'</div>';
 if(d.severity)h+='<div>Severity '+esc(d.severity)+', score '+Number(d.score).toFixed(2)+'</div>';
 h+='<div>'+esc(d.explanation)+'</div>';
 if(d.signals&&d.signals.length){h+='<h4>Signals</h4><table>';d.signals.forEach(s=>h+='<tr><td>'+esc(s.name)+'</td><td>+'+esc(s.weight)+'</td><td>'+esc(s.detail||'')+'</td></tr>');h+='</table>';}
 if(d.gaps&&d.gaps.length){h+='<h4>Telemetry gaps</h4>';d.gaps.forEach(x=>h+='<div class="warn">&bull; '+esc(x)+'</div>');}
 if(d.event_ids&&d.event_ids.length)h+='<h4>Supporting events</h4><div>'+d.event_ids.map(esc).join(', ')+'</div>';
 return h;}
net.on('click',p=>{const D=document.getElementById('detail');
 if(p.nodes.length)D.innerHTML=showNode(NODE[p.nodes[0]]);
 else if(p.edges.length)D.innerHTML=showEdge(EDGE[p.edges[0]]);});
}
</script></body></html>"""


def render_html(G: nx.MultiDiGraph, height: int = 640, inline_js: bool = True,
                allow_cdn_fallback: bool = True) -> str:
    data = json.dumps(graph_to_dict(G), default=str).replace("</", "<\\/")
    script = _vis_script_tag(inline_js, allow_cdn_fallback)
    page = PAGE.replace("__H__", str(height)).replace("__VIS__", script).replace("__DATA__", data)
    if not script:
        page = page.replace('<div id="net"></div>',
                            '<div id="net" style="display:grid;place-items:center">'
                            '<p>Interactive graph unavailable: no local vis-network bundle is installed, '
                            'and CDN fallback is disabled.</p></div>')
    return page


def graph_summary(G: nx.MultiDiGraph) -> Dict[str, int]:
    kinds: Dict[str, int] = {}
    for _, _, d in G.edges(data=True):
        kinds[d["kind"]] = kinds.get(d["kind"], 0) + 1
    return {"nodes": G.number_of_nodes(), **{f"edges_{k}": v for k, v in kinds.items()}}
