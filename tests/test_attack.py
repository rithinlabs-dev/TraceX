import json
from datetime import timedelta

from tracex.attack import load_mapping, validate_mapping
from tracex.pipeline import analyze_events
from tests.helpers import ASSETS, T0, dns, flow, logon, proc

DAY = 86400


def A(events):
    return analyze_events(events, ASSETS)


def baseline_filler():
    """Two days of benign activity so baseline-dependent logic has history."""
    out = [dns(f"bd{i}", -2 * DAY + i * 600, "HOST-A", "intranet.test") for i in range(6)]
    out += [proc("bp1", -2 * DAY, "HOST-A", "explorer.exe", "userinit.exe", 4, 1)]
    return out


def test_mapping_file_valid_and_versioned():
    m = load_mapping()
    assert validate_mapping(m) == [] and m["mapping_version"]
    for r in m["rules"]:
        assert r["status"] in ("observed", "inferred")


def test_mapping_rejects_unknown_detector():
    m = load_mapping()
    m["rules"][0]["detector"] = "not_a_detector"
    assert any("unknown detector" in e for e in validate_mapping(m))


def test_tactic_only_rules_have_no_invented_technique():
    m = load_mapping()
    tactic_only = [r for r in m["rules"] if r["technique_id"] is None]
    assert tactic_only and all(r["status"] == "inferred" or r["tactic"] for r in tactic_only)


def test_office_spawning_powershell_is_observed_t1059_001():
    ev = baseline_filler() + [proc("p1", 0, "HOST-A", "winword.exe", "explorer.exe", 20, 4),
                              proc("p2", 5, "HOST-A", "powershell.exe", "winword.exe", 21, 20, "powershell.exe -enc AAAA")]
    r = A(ev)
    ind = [i for i in r.indicators if i.technique_id == "T1059.001"]
    assert ind and ind[0].status == "observed" and "p2" in ind[0].event_ids


def test_mail_to_office_to_interpreter_chain_is_only_inferred_phishing():
    ev = baseline_filler() + [proc("p0", 0, "HOST-A", "outlook.exe", "explorer.exe", 19, 4),
                              proc("p1", 3, "HOST-A", "winword.exe", "outlook.exe", 20, 19),
                              proc("p2", 9, "HOST-A", "powershell.exe", "winword.exe", 21, 20, "powershell.exe -enc AAAA")]
    ph = [i for i in A(ev).indicators if i.technique_id == "T1566.001"]
    assert ph and all(i.status == "inferred" for i in ph)


def test_powershell_under_explorer_is_not_mapped():
    ev = baseline_filler() + [proc("p1", 0, "HOST-A", "powershell.exe", "explorer.exe", 21, 4, "powershell.exe Get-Service")]
    assert not [i for i in A(ev).indicators if i.rule_id in ("R001", "R002")]


def test_credential_dump_requires_command_line():
    base = baseline_filler()
    no_cmd = A(base + [proc("p1", 0, "HOST-A", "procdump.exe", "powershell.exe", 30, 21, None)])
    assert not [i for i in no_cmd.indicators if i.technique_id == "T1003.001"]
    with_cmd = A(base + [proc("p1", 0, "HOST-A", "procdump.exe", "powershell.exe", 30, 21, "procdump.exe -ma lsass.exe x.dmp")])
    assert [i for i in with_cmd.indicators if i.technique_id == "T1003.001" and i.status == "observed"]


def test_exfil_is_tactic_level_only():
    ev = baseline_filler() + [flow("n1", 0, "HOST-B", "10.0.0.2", "203.0.113.9", 443, 120_000_000)]
    ind = [i for i in A(ev).indicators if i.rule_id == "R008"]
    assert ind and all(i.technique_id is None and i.tactic == "Exfiltration" for i in ind)


def test_small_transfer_not_flagged():
    ev = baseline_filler() + [flow("n1", 0, "HOST-B", "10.0.0.2", "203.0.113.9", 443, 5_000_000)]
    assert not [i for i in A(ev).indicators if i.rule_id == "R008"]


def test_beaconing_flagged_for_new_rare_domain_but_not_baseline_domain():
    def beacon(domain, start):
        return [dns(f"{domain}{i}", start + i * 60 + (i % 3), "HOST-A", domain) for i in range(12)]
    new = A(baseline_filler() + beacon("evil.example.invalid", 0))
    assert [i for i in new.indicators if i.rule_id == "R003"]
    # the same periodic domain already present in the baseline window is benign
    old = beacon("vendor.example.test", -2 * DAY) + beacon("vendor.example.test", 0) + baseline_filler()
    assert not [i for i in A(old).indicators if i.rule_id == "R003"]


def test_irregular_queries_not_flagged_as_beacon():
    ev = baseline_filler() + [dns(f"x{i}", t, "HOST-A", "random.example.invalid")
                              for i, t in enumerate([0, 5, 200, 230, 900, 905, 2000, 2100])]
    assert not [i for i in A(ev).indicators if i.rule_id == "R003"]


def test_failed_logon_burst_is_attempt_not_compromise():
    ev = baseline_filler() + [logon(f"f{i}", 10 * i, "HOST-C", "svc_x", "10.0.0.1", ok=False) for i in range(6)]
    r = A(ev)
    assert r.host_status["HOST-C"].status != "confirmed" and r.host_status["HOST-C"].status != "probable"


def test_indicators_have_ids_and_explanations():
    ev = baseline_filler() + [proc("p1", 0, "HOST-A", "winword.exe", "explorer.exe", 20, 4),
                              proc("p2", 5, "HOST-A", "powershell.exe", "winword.exe", 21, 20, "powershell.exe -enc AAAA")]
    for i in A(ev).indicators:
        assert i.indicator_id.startswith("IND-") and i.explanation and i.event_ids
