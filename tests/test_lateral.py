from tracex.pipeline import analyze_events
from tests.helpers import ASSETS, T0, flow, logon, proc

DAY = 86400


def hop(prefix, t, dst_host, dst_ip, user, src_host, src_ip, ltype=3, port=445):
    return [flow(f"{prefix}n1", t - 2, src_host, src_ip, dst_ip, port, 5000),
            flow(f"{prefix}n2", t - 2, dst_host, src_ip, dst_ip, port, 5000),
            logon(f"{prefix}a", t, dst_host, user, src_ip, ltype=ltype)]


def baseline(user="dave"):
    ev = []
    for d in (-2, -1):                       # two baseline days of routine admin activity
        ev += hop(f"b{d}", d * DAY + 3600, "HOST-B", "10.0.0.2", user, "HOST-D", "10.0.0.4", ltype=10, port=3389)
    ev.append(proc("bp", -2 * DAY, "HOST-A", "explorer.exe", "userinit.exe", 4, 1))
    return ev


def run(events):
    return analyze_events(events, ASSETS)


def test_routine_remote_logon_is_not_alerted():
    ev = baseline() + hop("x", 3600, "HOST-B", "10.0.0.2", "dave", "HOST-D", "10.0.0.4", ltype=10, port=3389)
    r = run(ev)
    assert not [a for a in r.alerts if (a.src_host, a.dst_host) == ("HOST-D", "HOST-B")]
    assert any((s.src_host, s.dst_host) == ("HOST-D", "HOST-B") for s in r.lateral.suppressed)


def test_suppressed_items_kept_with_reason():
    ev = baseline() + hop("x", 3600, "HOST-B", "10.0.0.2", "dave", "HOST-D", "10.0.0.4", ltype=10, port=3389)
    assert all(s.reason and s.signals is not None for s in run(ev).lateral.suppressed)


def test_novel_service_account_from_tainted_source_is_alerted_with_explanation():
    ev = baseline() + [proc("p1", 100, "HOST-A", "procdump.exe", "powershell.exe", 30, 21, "procdump.exe -ma lsass.exe x.dmp")]
    ev += hop("x", 1000, "HOST-B", "10.0.0.2", "svc_backup", "HOST-A", "10.0.0.1")
    ev += [proc("p2", 1010, "HOST-B", "psexesvc.exe", "services.exe", 50, 10, user="svc_backup")]
    r = run(ev)
    al = [a for a in r.alerts if (a.src_host, a.dst_host) == ("HOST-A", "HOST-B")]
    assert al
    a = al[0]
    assert a.score >= 0.5 and a.severity in ("high", "critical") and a.explanation and a.supporting_event_ids
    assert a.timestamp and a.signals and any(s["name"] == "source_tainted" for s in a.signals)
    assert r.host_status["HOST-B"].status == "confirmed"


def test_incomplete_telemetry_hop_is_inferred_not_observed_and_dest_only_probable():
    ev = baseline() + [proc("p1", 100, "HOST-A", "procdump.exe", "powershell.exe", 30, 21, "procdump.exe -ma lsass.exe x.dmp")]
    ev += hop("x", 1000, "HOST-B", "10.0.0.2", "svc_backup", "HOST-A", "10.0.0.1")
    # APP-side authentication record missing for B -> C: only network flows exist
    ev += [flow("y1", 1500, "HOST-B", "10.0.0.2", "10.0.0.3", 3389, 9000), flow("y2", 1501, "HOST-B", "10.0.0.2", "10.0.0.3", 3389, 9000)]
    ev += [proc("p3", 1520, "HOST-C", "cmd.exe", "svchost.exe", 70, 60, user="svc_backup")]
    r = run(ev)
    al = [a for a in r.alerts if (a.src_host, a.dst_host) == ("HOST-B", "HOST-C")]
    assert al and al[0].evidence_status == "inferred" and al[0].outcome == "inferred"
    assert al[0].telemetry_gaps and al[0].severity != "critical"
    assert r.host_status["HOST-C"].status in ("probable", "suspected")
    assert r.host_status["HOST-C"].status != "confirmed"


def test_no_alert_without_corroboration_for_unknown_ip_logon():
    ev = baseline() + [logon("u1", 1000, "HOST-B", "svc_backup", "10.88.88.88")]
    assert not run(ev).alerts


def test_baseline_gating_short_capture_does_not_claim_novelty():
    ev = hop("x", 3600, "HOST-B", "10.0.0.2", "dave", "HOST-D", "10.0.0.4", ltype=10, port=3389)
    r = run(ev)   # < 24 h of data
    assert not r.baseline.sufficient
    assert any("baseline" in w.lower() for w in r.warnings)
    for a in r.alerts:
        assert not any(s["name"] == "novel_edge" for s in a.signals)


def test_failed_burst_is_attempt_only_not_success():
    ev = baseline() + [logon(f"f{i}", 1000 + 8 * i, "HOST-C", "svc_x", "10.0.0.1", ok=False) for i in range(6)]
    r = run(ev)
    fa = [a for a in r.alerts if a.dst_host == "HOST-C"]
    assert fa and all(a.outcome == "attempt_failed" for a in fa)
    assert r.host_status["HOST-C"].status in ("no_evidence", "suspected")


def test_chain_links_require_topology_continuity():
    ev = baseline() + [proc("p1", 100, "HOST-A", "procdump.exe", "powershell.exe", 30, 21, "procdump.exe -ma lsass.exe x.dmp")]
    ev += hop("x", 1000, "HOST-B", "10.0.0.2", "svc_backup", "HOST-A", "10.0.0.1")
    ev += hop("y", 1500, "HOST-C", "10.0.0.3", "svc_backup", "HOST-B", "10.0.0.2")
    r = run(ev)
    links = r.lateral.chain_links
    assert links
    for l in links:
        a1 = next(a for a in r.alerts if a.alert_id == l.src)
        a2 = next(a for a in r.alerts if a.alert_id == l.dst)
        assert a1.dst_host == a2.src_host
