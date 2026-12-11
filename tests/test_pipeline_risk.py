from datetime import datetime

from tracex.config import SAMPLE_DIR
from tracex.config import Config
from tracex.pipeline import analyze_directory, analyze_events
from tests.test_lateral import baseline, hop, run
from tests.helpers import ASSETS, flow, proc


def sample():
    return analyze_directory(SAMPLE_DIR)


def test_sample_host_statuses():
    r = sample()
    st = {h: s.status for h, s in r.host_status.items()}
    assert st["WS-ALICE-01"] == "confirmed" and st["SRV-FILE-01"] == "confirmed"
    assert st["SRV-APP-01"] == "probable"
    for h in ("WS-BOB-02", "WS-CAROL-03", "WS-DAVE-04", "SRV-BACKUP-01"):
        assert st[h] == "no_evidence"


def test_sample_benign_remote_activity_not_alerted():
    r = sample()
    pairs = {(a.src_host, a.dst_host) for a in r.alerts}
    for benign in [("WS-CAROL-03", "SRV-APP-01"), ("WS-CAROL-03", "SRV-FILE-01"), ("SRV-BACKUP-01", "SRV-FILE-01"),
                   ("WS-BOB-02", "SRV-APP-01"), ("WS-BOB-02", "SRV-FILE-01")]:
        assert benign not in pairs
    # alice's own logon to FILE from the compromised workstation is not reported as attacker movement
    assert not [a for a in r.alerts if a.user == "alice"]


def test_sample_benign_periodic_domain_not_flagged():
    assert not [i for i in sample().indicators if i.rule_id == "R003" and "vendor" in i.explanation]


def test_sample_entry_point_and_incident():
    r = sample()
    assert len(r.incidents) == 1
    inc = r.incidents[0]
    assert inc.entry_point["host"] == "WS-ALICE-01" and inc.entry_point["caveat"]
    assert inc.severity == "critical"


def test_timeline_is_chronological_and_complete():
    inc = sample().incidents[0]
    ts = [e["timestamp"] for e in inc.timeline]
    assert ts == sorted(ts) and len(ts) >= 8
    assert {e["status"] for e in inc.timeline} <= {"observed", "inferred"}
    assert any(e["status"] == "inferred" for e in inc.timeline) and any(e["status"] == "observed" for e in inc.timeline)


def test_stages_ordered_by_tactic():
    from tracex.attack import TACTIC_ORDER
    idx = [TACTIC_ORDER.index(s["tactic"]) for s in sample().incidents[0].stages]
    assert idx == sorted(idx)


def test_ranking_excludes_confirmed_and_probable_and_is_bounded():
    r = sample()
    inc = r.incidents[0]
    names = [x["host_id"] for x in inc.risk_ranking]
    assert names and not set(names) & {"WS-ALICE-01", "SRV-FILE-01", "SRV-APP-01"}
    assert all(0.0 <= x["score"] <= 1.0 for x in inc.risk_ranking)
    assert [x["rank"] for x in inc.risk_ranking] == list(range(1, len(names) + 1))
    assert names[0] == "SRV-BACKUP-01"          # failed logons from APP + 445 flows + criticality


def test_ranking_scores_are_explainable_and_sum():
    for x in sample().incidents[0].risk_ranking:
        assert abs(sum(f["contribution"] for f in x["factors"]) - x["score"]) < 0.01
        assert x["label"].startswith(("Predicted", "Suspected"))
        assert all(f["detail"] for f in x["factors"])


def test_no_telemetry_hosts_flagged_not_assumed_clean():
    r = sample()
    for h in ("SRV-DB-01", "DC-01"):
        assert not r.host_status[h].has_telemetry
        assert r.host_status[h].status == "no_evidence"
    rk = {x["host_id"]: x for x in r.incidents[0].risk_ranking}
    assert any("telemetry" in n.lower() for n in rk["DC-01"]["notes"])


def test_weights_renormalised_when_criticality_missing():
    from tracex.entities import Asset
    from tracex.pipeline import analyze_events
    ev = baseline() + [proc("p1", 100, "HOST-A", "procdump.exe", "powershell.exe", 30, 21, "procdump.exe -ma lsass.exe x.dmp")]
    ev += hop("x", 1000, "HOST-B", "10.0.0.2", "svc_backup", "HOST-A", "10.0.0.1")
    from tests.helpers import flow
    ev += [flow(f"z{i}", 1100 + i, "HOST-A", "10.0.0.1", "10.0.0.4", 445, 100) for i in range(5)]
    assets = [Asset("HOST-A", ["10.0.0.1"]), Asset("HOST-B", ["10.0.0.2"]), Asset("HOST-D", ["10.0.0.4"])]
    r = analyze_events(ev, assets)
    rk = r.incidents[0].risk_ranking
    d = next(x for x in rk if x["host_id"] == "HOST-D")
    crit = next(f for f in d["factors"] if f["name"] == "asset_criticality")
    assert not crit["available"] and crit["weight"] == 0
    assert abs(sum(f["weight"] for f in d["factors"]) - 1.0) < 0.01


def test_empty_input_does_not_crash():
    from tracex.pipeline import analyze_events
    r = analyze_events([], None)
    assert r.incidents == [] and r.alerts == []


def test_config_roundtrip():
    c = Config(alert_threshold=0.6)
    assert Config.from_dict(c.to_dict()).alert_threshold == 0.6


def test_pipeline_warns_when_detected_activity_is_in_baseline_window():
    from tests.test_attack import DAY, baseline_filler
    from tests.helpers import dns
    ev = baseline_filler() + [
        proc("early_attack", -2 * DAY + 120, "HOST-A", "procdump.exe", "powershell.exe",
             30, 21, "procdump.exe -ma lsass.exe x.dmp"),
        dns("late", 2 * DAY, "HOST-A", "later.test"),
    ]
    result = analyze_events(ev, ASSETS)
    assert any("inside the baseline window" in warning for warning in result.warnings)


def test_pipeline_warns_when_confirmation_threshold_is_lower_than_alert_threshold():
    ev = baseline() + hop("x", 3600, "HOST-B", "10.0.0.2", "dave", "HOST-D", "10.0.0.4")
    result = analyze_events(ev, ASSETS, Config(alert_threshold=0.7, confirm_threshold=0.5))
    assert any("below the alert threshold" in warning for warning in result.warnings)


def test_infrastructure_port_factor_downweights_connectivity_risk():
    ev = baseline()
    ev += [proc("p1", 100, "HOST-A", "procdump.exe", "powershell.exe", 30, 21,
                "procdump.exe -ma lsass.exe x.dmp")]
    ev += hop("x", 1000, "HOST-B", "10.0.0.2", "svc_backup", "HOST-A", "10.0.0.1")
    ev += [flow("infra", 1200, "HOST-B", "10.0.0.2", "10.0.0.3", 53)]
    full = analyze_events(ev, ASSETS, Config(infrastructure_port_factor=1.0))
    downweighted = analyze_events(ev, ASSETS, Config(infrastructure_port_factor=0.25))
    full_candidate = next(r for r in full.incidents[0].risk_ranking if r["host_id"] == "HOST-C")
    low_candidate = next(r for r in downweighted.incidents[0].risk_ranking if r["host_id"] == "HOST-C")
    full_factor = next(f for f in full_candidate["factors"] if f["name"] == "direct_connectivity")
    low_factor = next(f for f in low_candidate["factors"] if f["name"] == "direct_connectivity")
    assert abs(low_factor["value"] - full_factor["value"] * 0.25) <= 0.001
    assert "down-weighted" in low_factor["detail"]


def test_suspected_only_incidents_can_be_disabled():
    from tracex.reconstruct import HostStatus, build_incidents
    statuses = {"HOST-A": HostStatus("HOST-A", status="suspected")}
    assert build_incidents(statuses, [], [], Config(suspected_only_incidents=True))
    assert not build_incidents(statuses, [], [], Config(suspected_only_incidents=False))


def test_pipeline_resolves_entities_and_links_alerts_once(monkeypatch):
    from tracex.entities import EntityResolver
    from tracex import lateral
    original_learn = EntityResolver.learn
    original_link = lateral.link_alert_chain
    counts = {"learn": 0, "link": 0}

    def learn_once(self, events):
        counts["learn"] += 1
        return original_learn(self, events)

    def link_once(alerts, cfg):
        counts["link"] += 1
        return original_link(alerts, cfg)

    monkeypatch.setattr(EntityResolver, "learn", learn_once)
    monkeypatch.setattr(lateral, "link_alert_chain", link_once)
    events = baseline() + [
        proc("p1", 100, "HOST-A", "procdump.exe", "powershell.exe", 30, 21,
             "procdump.exe -ma lsass.exe x.dmp")
    ] + hop("x", 1000, "HOST-B", "10.0.0.2", "svc_backup", "HOST-A", "10.0.0.1")
    analyze_events(events, ASSETS)
    assert counts == {"learn": 1, "link": 1}
