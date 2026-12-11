import json
from datetime import timezone

from tracex.config import Config
from tracex.ingest import ingest_files, normalize_timestamp, read_records

try:
    from tests.helpers import *  # noqa
except ImportError:  # run as plain script dir
    pass


def test_timestamp_iso_z():
    t, f = normalize_timestamp("2026-03-10T09:12:00Z")
    assert t.isoformat() == "2026-03-10T09:12:00+00:00" and f is None


def test_timestamp_offset_converted_to_utc():
    t, f = normalize_timestamp("2026-03-10T14:42:00+05:30")
    assert t.astimezone(timezone.utc).isoformat() == "2026-03-10T09:12:00+00:00"


def test_timestamp_space_separated_offset():
    t, _ = normalize_timestamp("2026-03-10 09:12:00+00:00")
    assert t.hour == 9


def test_timestamp_epoch_seconds_and_millis():
    a, _ = normalize_timestamp(1773133920)
    b, _ = normalize_timestamp(1773133920000)
    assert a == b


def test_timestamp_naive_gets_flag_and_assumed_zone():
    t, f = normalize_timestamp("2026-03-10 09:12:00", "Asia/Kolkata")
    assert f == "assumed_timezone" and t.astimezone(timezone.utc).hour == 3


def test_timestamp_malformed_and_missing():
    assert normalize_timestamp("not-a-time")[1] == "malformed_timestamp"
    assert normalize_timestamp("")[1] == "missing_timestamp"
    assert normalize_timestamp("not-a-time")[0] is None


def test_csv_and_json_and_jsonl_parse():
    csv_text = "timestamp,host_id,username,event_outcome,source_ip\n2026-03-10T09:00:00Z,H1,bob,success,10.0.0.1\n"
    r = ingest_files([("auth.csv", csv_text)])
    assert len(r.events) == 1 and r.events[0].event_type == "auth_success"
    js = json.dumps([{"time": "2026-03-10T09:00:00Z", "computer": "H1", "image": "C:\\Windows\\cmd.exe", "pid": 5}])
    r = ingest_files([("process.json", js)])
    assert r.events[0].process_name == "cmd.exe" and r.events[0].process_id == 5
    jl = '{"timestamp":"2026-03-10T09:00:00Z","host_id":"H1","domain":"A.Example.Test."}\n{"timestamp":"2026-03-10T09:01:00Z","host_id":"H1","domain":"b.test"}\n'
    r = ingest_files([("dns.jsonl", jl)])
    assert [e.domain for e in r.events] == ["a.example.test", "b.test"]


def test_malformed_rows_are_kept_and_flagged_not_dropped():
    csv_text = ("timestamp,host_id,username,event_outcome,source_ip\n"
                "bad,H1,bob,success,10.0.0.1\n"
                "2026-03-10T09:00:00Z,H1,,success,10.0.0.1\n"
                "2026-03-10T09:00:01Z,H1,bob,,10.0.0.1\n"
                "2026-03-10T09:00:02Z,H1,bob,success,999.1.1.1\n"
                "2026-03-10T09:00:03Z,H1,bob,success,10.0.0.1\n")
    r = ingest_files([("auth.csv", csv_text)])
    assert len(r.events) == 5
    flags = [set(e.quality_flags) for e in r.events]
    assert "malformed_timestamp" in flags[0]
    assert "missing_username" in flags[1]
    assert flags[2] & {"missing_event_outcome", "unrecognised_outcome"} or r.events[2].event_type == "auth_unknown"
    assert "invalid_source_ip" in flags[3] and r.events[3].source_ip is None
    assert not flags[4]
    assert len(r.errors) >= 4


def test_raw_event_preserved():
    r = ingest_files([("dns.csv", "timestamp,host_id,domain,extra\n2026-03-10T09:00:00Z,H1,a.test,KEEPME\n")])
    assert "KEEPME" in r.events[0].raw_event


def test_duplicate_event_ids_renamed_not_dropped():
    csv_text = "event_id,timestamp,host_id,domain\nX,2026-03-10T09:00:00Z,H1,a.test\nX,2026-03-10T09:00:01Z,H1,b.test\n"
    r = ingest_files([("dns.csv", csv_text)])
    assert len(r.events) == 2 and len({e.event_id for e in r.events}) == 2


def test_unknown_file_kept_as_unclassified():
    r = ingest_files([("mystery.csv", "a,b\n1,2\n")])
    assert len(r.events) == 1 and r.events[0].event_type == "unknown"


def test_empty_and_broken_json_do_not_crash():
    r = ingest_files([("auth.json", "{not json")])
    assert r.events == [] or all("malformed" in " ".join(e.quality_flags) for e in r.events)
    assert any(e.severity == "error" for e in r.errors)
    assert ingest_files([("dns.csv", "")]).events == []


def test_wrapped_json():
    js = json.dumps({"events": [{"timestamp": "2026-03-10T09:00:00Z", "host_id": "H1", "domain": "a.test"}]})
    assert len(ingest_files([("dns.json", js)]).events) == 1


def test_csv_delimiter_comes_from_header_not_command_line():
    content = ("timestamp;host_id;process_name;command_line\n"
               "2026-03-10T09:00:00Z;H1;cmd.exe;cmd.exe /c echo one,two,three\n")
    result = ingest_files([("process.csv", content)])
    assert result.events[0].host_id == "H1"
    assert result.events[0].command_line == "cmd.exe /c echo one,two,three"


def test_ambiguous_day_month_timestamp_is_flagged():
    content = ("timestamp,host_id,username,event_outcome,source_ip\n"
               "03/04/2026,H1,bob,success,10.0.0.1\n")
    result = ingest_files([("auth.csv", content)])
    assert "ambiguous_date_order" in result.events[0].quality_flags
    assert any(e.code == "ambiguous_date_order" and e.severity == "warning" for e in result.errors)
