"""SQLite persistence: normalised events plus generic JSON artifacts (alerts, indicators, ...)."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Iterable, List, Optional, Union

from .schema import Event
from .util import iso, to_jsonable

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  event_id TEXT PRIMARY KEY, timestamp TEXT, host_id TEXT, username TEXT, event_type TEXT,
  source_ip TEXT, destination_ip TEXT, destination_host TEXT, process_id INTEGER, parent_process_id INTEGER,
  process_name TEXT, domain TEXT, event_outcome TEXT, raw_event TEXT, source_file TEXT, source_type TEXT,
  source_host TEXT, logon_type INTEGER, command_line TEXT, parent_process_name TEXT, destination_port INTEGER,
  protocol TEXT, bytes_out INTEGER, answer_ip TEXT, quality_flags TEXT);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS ix_events_host ON events(host_id);
CREATE TABLE IF NOT EXISTS artifacts(kind TEXT, artifact_id TEXT, body TEXT, PRIMARY KEY(kind, artifact_id));
"""
_COLS = (
    "event_id", "timestamp", "host_id", "username", "event_type", "source_ip", "destination_ip",
    "destination_host", "process_id", "parent_process_id", "process_name", "domain", "event_outcome",
    "raw_event", "source_file", "source_type", "source_host", "logon_type", "command_line",
    "parent_process_name", "destination_port", "protocol", "bytes_out", "answer_ip", "quality_flags",
)


def _secure_file(path: Union[str, Path]) -> None:
    if str(path) == ":memory:":
        return
    p = Path(path)
    if os.name == "nt":
        p.touch(exist_ok=True)
        identity = subprocess.run(["whoami"], check=True, capture_output=True, text=True).stdout.strip()
        subprocess.run(["icacls", str(p), "/inheritance:r", "/grant:r", f"{identity}:(F)"],
                       check=True, capture_output=True, text=True)
        return
    if p.exists():
        os.chmod(p, 0o600)
        return
    try:
        fd = os.open(str(p), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    except FileExistsError:
        os.chmod(p, 0o600)
    else:
        os.close(fd)


def connect(path: Union[str, Path] = ":memory:") -> sqlite3.Connection:
    _secure_file(path)
    con = sqlite3.connect(str(path))
    con.executescript(SCHEMA)
    return con


def _save_events(con: sqlite3.Connection, events: Iterable[Event]) -> int:
    rows = []
    for e in events:
        d = e.to_row()
        rows.append(tuple(d.get(c) for c in _COLS))
    con.executemany(f"INSERT OR REPLACE INTO events({','.join(_COLS)}) VALUES({','.join('?' * len(_COLS))})", rows)
    return len(rows)


def save_events(con: sqlite3.Connection, events: Iterable[Event]) -> int:
    count = _save_events(con, events)
    con.commit()
    return count


def load_events(con: sqlite3.Connection) -> List[Event]:
    out = []
    for row in con.execute(f"SELECT {','.join(_COLS)} FROM events ORDER BY timestamp, event_id"):
        d = dict(zip(_COLS, row))
        ts = d["timestamp"]
        d["timestamp"] = datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None
        d["quality_flags"] = [f for f in (d["quality_flags"] or "").split(";") if f]
        d["raw_event"] = d["raw_event"] or ""
        d["source_file"] = d["source_file"] or ""
        out.append(Event(**d))
    return out


def _save_artifacts(con: sqlite3.Connection, kind: str, items: Iterable, id_attr: str) -> int:
    n = 0
    for it in items:
        j = to_jsonable(it)
        con.execute("INSERT OR REPLACE INTO artifacts VALUES(?,?,?)", (kind, str(j[id_attr]), json.dumps(j)))
        n += 1
    return n


def save_artifacts(con: sqlite3.Connection, kind: str, items: Iterable, id_attr: str) -> int:
    n = _save_artifacts(con, kind, items, id_attr)
    con.commit()
    return n


def load_artifacts(con: sqlite3.Connection, kind: str) -> List[dict]:
    return [json.loads(b) for (b,) in con.execute("SELECT body FROM artifacts WHERE kind=? ORDER BY artifact_id", (kind,))]


def save_analysis(con: sqlite3.Connection, result) -> None:
    with con:
        con.execute("DELETE FROM events")
        con.execute("DELETE FROM artifacts")
        _save_events(con, result.events)
        _save_artifacts(con, "alert", result.alerts, "alert_id")
        _save_artifacts(con, "indicator", result.indicators, "indicator_id")
        _save_artifacts(con, "incident", result.incidents, "incident_id")
        _save_artifacts(con, "relationship", result.relationships, "rel_id")
