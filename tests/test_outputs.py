import json
import shutil
import subprocess
import re

from tracex import report, storage
from tracex.config import SAMPLE_DIR
from tracex.evaluate import evaluate, prf, run_scenario
from tracex.graph import build_graph, render_html, graph_to_dict
from tracex.pipeline import analyze_directory, analyze_events


def sample():
    return analyze_directory(SAMPLE_DIR)


def test_storage_roundtrip_preserves_events():
    r = sample()
    con = storage.connect()
    storage.save_events(con, r.events)
    back = storage.load_events(con)
    assert len(back) == len(r.events)
    a = {e.event_id: e for e in r.events}
    for e in back[:200]:
        o = a[e.event_id]
        assert (e.host_id, e.username, e.event_type, e.process_name, e.domain) == (o.host_id, o.username, o.event_type, o.process_name, o.domain)
        assert e.timestamp == o.timestamp and e.raw_event == o.raw_event and e.quality_flags == o.quality_flags


def test_storage_artifacts_roundtrip():
    r = sample()
    con = storage.connect()
    storage.save_analysis(con, r)
    alerts = storage.load_artifacts(con, "alert")
    assert {a["alert_id"] for a in alerts} == {a.alert_id for a in r.alerts}
    assert storage.load_artifacts(con, "incident")[0]["incident_id"] == "INC-001"


def test_save_analysis_replaces_previous_saved_run():
    first = sample()
    con = storage.connect()
    storage.save_analysis(con, first)
    empty = analyze_events([], None)
    storage.save_analysis(con, empty)
    assert storage.load_events(con) == []
    assert all(storage.load_artifacts(con, kind) == []
               for kind in ("alert", "indicator", "incident", "relationship"))


def test_saved_database_permissions_are_restricted_when_supported(tmp_path):
    import os
    import subprocess
    import stat
    path = tmp_path / "private.db"
    con = storage.connect(path)
    con.close()
    if os.name == "nt":
        acl = subprocess.run(["icacls", str(path)], check=True, capture_output=True, text=True).stdout
        assert "(F)" in acl
    else:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_reanalysis_from_storage_matches_confirmed_hosts():
    r = sample()
    con = storage.connect()
    storage.save_events(con, r.events)
    from tracex.entities import load_assets
    r2 = analyze_events(storage.load_events(con), load_assets(SAMPLE_DIR / "assets.csv"))
    f = lambda x: {h for h, s in x.host_status.items() if s.status == "confirmed"}  # noqa: E731
    assert f(r) == f(r2)


def test_markdown_report_contents_and_labels():
    md = report.to_markdown(sample())
    for needle in ("INC-001", "WS-ALICE-01", "Probable entry point", "NOT a probability", "Limitations", "T1059.001",
                   "observed", "inferred", "Attempted, not achieved", "SRV-BACKUP-01"):
        assert needle in md, needle
    assert "SIEM" in md   # limitation states there is no SIEM integration


def test_json_report_valid_and_complete():
    d = json.loads(report.to_json(sample()))
    assert d["incidents"][0]["incident_id"] == "INC-001" and d["alerts"] and d["indicators"] and d["limitations"]


def test_graph_nodes_edges_and_styles():
    r = sample()
    G = build_graph(r, r.incidents[0])
    assert {"WS-ALICE-01", "SRV-FILE-01", "SRV-APP-01", "SRV-BACKUP-01"} <= set(G.nodes)
    kinds = {d["kind"] for _, _, d in G.edges(data=True)}
    assert {"lateral", "predicted", "attempted"} <= kinds
    d = graph_to_dict(G)
    pred_edges = [e for e in d["edges"] if e["kind"] == "predicted"]
    assert pred_edges and all(e["dashes"] for e in pred_edges)           # predictions never drawn solid
    inferred = [e for e in d["edges"] if e["kind"] == "lateral" and e["data"]["evidence_status"] == "inferred"]
    assert inferred and all(e["dashes"] for e in inferred)
    colours = {n["id"]: n["kind"] for n in d["nodes"]}
    assert colours["WS-ALICE-01"] == "confirmed" and colours["SRV-APP-01"] == "probable"
    assert colours["SRV-BACKUP-01"] in ("predicted", "attempted")
    predicted_nodes = [n for n in d["nodes"] if n["kind"] == "predicted"]
    assert predicted_nodes and all(n["shape"] == "dot" and n["size"] > 22 for n in predicted_nodes)


def test_graph_html_has_legend_and_evidence_panel_and_valid_js():
    r = sample()
    h = render_html(build_graph(r, r.incidents[0]))
    assert "Legend" in h and "Predicted next target" in h and "showEdge" in h and "</script>" in h
    if shutil.which("node"):
        js = re.findall(r"<script>(.*?)</script>", h, re.S)[-1]
        open("/tmp/_tracex_graph.js", "w").write(js)
        p = subprocess.run(["node", "--check", "/tmp/_tracex_graph.js"], capture_output=True, text=True)
        assert p.returncode == 0, p.stderr


def test_graph_without_predictions_has_no_predicted_edges():
    r = sample()
    G = build_graph(r, r.incidents[0], include_predictions=False)
    assert not [1 for _, _, d in G.edges(data=True) if d["kind"] == "predicted"]


def test_graph_can_disable_public_cdn_fallback():
    result = sample()
    G = build_graph(result, result.incidents[0])
    h = render_html(G, inline_js=False, allow_cdn_fallback=False)
    assert "https://unpkg.com/vis-network" not in h
    assert "CDN fallback is disabled" in h


def test_prf_math():
    m = prf({1, 2, 3}, {2, 3, 4})
    assert abs(m["precision"] - 2 / 3) < 1e-9 and abs(m["recall"] - 2 / 3) < 1e-9
    assert prf(set(), set())["precision"] is None


def test_evaluation_on_clean_scenario_and_determinism():
    a, b = run_scenario(7), run_scenario(7)
    assert a == b                                           # reproducible
    assert a["host_level"]["recall"] == 1.0 and a["entry_point_correct"]
    assert a["benign_false_alarms"]["count"] == 0
    assert a["next_targets"]["confirmed_excluded"]


def test_evaluation_degrades_gracefully_with_loss():
    r = run_scenario(3, 0.25)
    assert 0.0 <= (r["host_level"]["recall"] or 0.0) <= 1.0
    assert r["next_targets"]["confirmed_excluded"]


def test_generator_is_fictional_and_reproducible():
    from tracex.synthetic import generate
    a, b = generate(5), generate(5)
    assert a == b and generate(5) != generate(6)
    txt = (SAMPLE_DIR / "dns_queries.csv").read_text()
    assert ".invalid" in txt and "198.51.100.77" in txt          # reserved/documentation namespaces only


def test_sample_has_at_least_three_hosts_and_benign_plus_gap_scenarios():
    r = sample()
    reporting = {e.host_id for e in r.events if e.host_id}
    assert len(reporting) >= 3
    assert any(not s.has_telemetry for s in r.host_status.values())
    assert any(a.telemetry_gaps for a in r.alerts)


def test_upload_path_with_bytes_matches_directory_analysis():
    from tracex.pipeline import analyze_files
    items = [(p.name, p.read_bytes()) for p in sorted(SAMPLE_DIR.iterdir())
             if p.suffix in (".csv", ".json") and p.name not in ("assets.csv", "ground_truth.json")]
    r = analyze_files(items, (SAMPLE_DIR / "assets.csv").read_bytes())
    d = sample()
    assert len(r.events) == len(d.events)
    assert {h: s.status for h, s in r.host_status.items()} == {h: s.status for h, s in d.host_status.items()}


def test_ingest_summary_reports_flagged_rows():
    r = sample()
    auth = next(f for f in r.file_summaries if f["source_type"] == "auth")
    assert auth["flagged_events"] >= 4 and auth["events"] == auth["rows"]
