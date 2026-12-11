from tracex.config import Config
from tracex.entities import EntityResolver, _networks, classify_user, is_internal, normalize_domain, normalize_host, normalize_user
from tests.helpers import ASSETS, T0, flow


def test_normalisation():
    assert normalize_host("ws-alice-01.corp.example.test") == "WS-ALICE-01"
    assert normalize_user("CORP\\Alice") == "alice" and normalize_user("Alice@corp.test") == "alice"
    assert normalize_domain("Example.TEST.") == "example.test"


def test_internal_network_ranges_are_cached():
    _networks.cache_clear()
    cfg = Config(internal_networks=("10.0.0.0/8",))
    assert is_internal("10.2.3.4", cfg)
    hits = _networks.cache_info().hits
    assert is_internal("10.9.8.7", cfg)
    assert _networks.cache_info().hits == hits + 1


def test_user_classes():
    cfg = Config()
    assert classify_user("svc_backup", cfg) == "service"
    assert classify_user("alice", cfg) == "human"
    assert classify_user("WS-1$", cfg) == "machine"


def test_asset_ip_resolution_authoritative():
    r = EntityResolver(ASSETS, Config())
    assert r.host_for_ip("10.0.0.2") == "HOST-B" and r.host_for_ip("10.9.9.9") is None
    assert r.criticality("HOST-C") == 5 and r.role("HOST-B") == "server"


def test_ip_learned_only_when_unambiguous_and_sensor_not_learned():
    r = EntityResolver(None, Config())
    evs = [flow("n1", 1, "H1", "10.1.1.1", "10.1.1.9", 445), flow("n2", 2, "H1", "10.1.1.1", "10.1.1.8", 445)]
    r.learn(evs)
    assert r.host_for_ip("10.1.1.1") == "H1"
    # a reporter with many distinct source IPs is a sensor/server view: nothing is learned from it
    r2 = EntityResolver(None, Config())
    r2.learn([flow(f"n{i}", i, "SENSOR", f"10.2.2.{i}", "10.2.2.250", 80) for i in range(1, 6)])
    assert r2.host_for_ip("10.2.2.1") is None
    # two hosts claiming the same source IP: ambiguous, not resolved
    r3 = EntityResolver(None, Config())
    r3.learn([flow("a", 1, "H1", "10.3.3.3", "10.3.3.9", 80), flow("b", 2, "H2", "10.3.3.3", "10.3.3.9", 80)])
    assert r3.host_for_ip("10.3.3.3") is None and "10.3.3.3" in r3.ambiguous_ips


def test_resolve_events_sets_hosts():
    r = EntityResolver(ASSETS, Config())
    from tests.helpers import logon
    e = r.resolve_events([logon("a", 1, "host-b.corp.test", "CORP\\Bob", "10.0.0.1")])[0]
    assert e.host_id == "HOST-B" and e.username == "bob" and e.source_host == "HOST-A"
