from tracex.config import Config
from tracex.correlate import correlate
from tracex.entities import EntityResolver
from tests.helpers import ASSETS, flow, logon, proc


def run(events):
    cfg = Config()
    res = EntityResolver(ASSETS, cfg)
    ev = res.resolve_events(events)
    return correlate(ev, res, cfg)


def test_shared_username_alone_creates_no_cross_host_link():
    ctx = run([logon("a1", 0, "HOST-A", "bob", ""), logon("a2", 5, "HOST-B", "bob", ""),
               logon("a3", 10, "HOST-C", "bob", "")])
    assert not [r for r in ctx.relationships if r.kind in ("REMOTE_AUTH", "NET_CONNECTION")]


def test_shared_ip_without_identity_is_not_linked_to_a_host():
    ctx = run([logon("a1", 0, "HOST-B", "bob", "10.77.77.77")])
    ra = ctx.rels("REMOTE_AUTH")
    assert all(not r.src.startswith("HOST") for r in ra)   # unknown IP is never guessed into a host


def test_remote_auth_resolved_through_source_ip_with_reason():
    ctx = run([logon("a1", 100, "HOST-B", "svc_x", "10.0.0.1")])
    r = ctx.rels("REMOTE_AUTH")[0]
    assert (r.src, r.dst) == ("HOST-A", "HOST-B") and r.reasons and 0 < r.confidence <= 1
    assert "source_ip_resolved" in r.components


def test_network_corroboration_raises_confidence():
    base = run([logon("a1", 100, "HOST-B", "svc_x", "10.0.0.1")]).rels("REMOTE_AUTH")[0].confidence
    both = run([logon("a1", 100, "HOST-B", "svc_x", "10.0.0.1"),
                flow("n1", 98, "HOST-A", "10.0.0.1", "10.0.0.2", 445)]).rels("REMOTE_AUTH")[0].confidence
    assert both > base


def test_every_relationship_has_a_reason_and_valid_confidence():
    ctx = run([logon("a1", 100, "HOST-B", "svc_x", "10.0.0.1"), flow("n1", 98, "HOST-A", "10.0.0.1", "10.0.0.2", 445),
               logon("a2", 200, "HOST-C", "svc_x", "10.0.0.2", ok=False)])
    assert ctx.relationships
    for r in ctx.relationships:
        assert r.reasons and 0.0 <= r.confidence <= 1.0 and r.evidence_status in ("observed", "inferred")


def test_process_parent_links_and_ancestry():
    ctx = run([proc("p1", 0, "HOST-A", "outlook.exe", "explorer.exe", 10, 4), proc("p2", 5, "HOST-A", "winword.exe", "outlook.exe", 11, 10),
               proc("p3", 9, "HOST-A", "powershell.exe", "winword.exe", 12, 11)])
    e = ctx.by_id["p3"]
    assert ctx.proc.ancestor_names(e)[:2] == ["winword.exe", "outlook.exe"]


def test_same_pid_on_other_host_is_not_a_parent():
    ctx = run([proc("p1", 0, "HOST-B", "outlook.exe", "explorer.exe", 10, 4), proc("p3", 9, "HOST-A", "powershell.exe", "winword.exe", 12, 10)])
    assert ctx.proc.parent_of(ctx.by_id["p3"]) is None


def test_events_without_timestamp_are_excluded_but_reported():
    from tracex.schema import Event
    bad = Event(event_id="u1", timestamp=None, host_id="HOST-A", username="x", event_type="auth_success")
    ctx = run([bad, logon("a1", 1, "HOST-A", "bob", "")])
    assert [e.event_id for e in ctx.undated] == ["u1"] and all(e.timestamp for e in ctx.events)
