"""Telemetry ingestion: CSV/JSON readers, schema validation, normalisation.

Design rules
* Nothing is silently discarded: malformed rows become events carrying ``quality_flags``
  and every problem is reported as an :class:`IngestError`.
* The original record is preserved verbatim (JSON) in ``Event.raw_event``.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, List, Optional, Tuple, Union
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dateutil import parser as dtparser

from . import schema as S
from .config import Config
from .schema import Event

MAX_ERRORS_PER_FILE = 500
_PLACEHOLDERS = {"", "-", "null", "none", "nan", "n/a", "na", "?"}
_DATE_RE = re.compile(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}")
_LOOKUP = {alias: canon for canon, aliases in S.ALIASES.items() for alias in aliases}


@dataclass
class IngestError:
    source_file: str
    row: Optional[int]
    severity: str          # error | warning | info
    code: str
    message: str


@dataclass
class IngestResult:
    events: List[Event] = field(default_factory=list)
    errors: List[IngestError] = field(default_factory=list)
    files: List[dict] = field(default_factory=list)


# --------------------------------------------------------------------------- timestamps
def _tz(name: str):
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        return None


def _from_epoch(v: float) -> Tuple[Optional[datetime], Optional[str]]:
    a = abs(v)
    if a > 1e17:
        v /= 1e9
    elif a > 1e14:
        v /= 1e6
    elif a > 1e11:
        v /= 1e3
    try:
        out = datetime.fromtimestamp(v, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None, "malformed_timestamp"
    if not (1990 <= out.year <= 2100):
        return None, "malformed_timestamp"
    return out, None


_AMBIG_RE = re.compile(r"^\s*(\d{1,2})[-/.](\d{1,2})[-/.](\d{2,4})(?!\d)")


def is_ambiguous_date(value: Any) -> bool:
    """True for strings like 03/04/2024 where day-first and month-first readings differ."""
    if not isinstance(value, str):
        return False
    m = _AMBIG_RE.match(value)
    if not m:
        return False
    a, b = int(m.group(1)), int(m.group(2))
    return a <= 12 and b <= 12 and a != b


def normalize_timestamp(value: Any, assume_tz: str = "UTC") -> Tuple[Optional[datetime], Optional[str]]:
    """Return (UTC datetime | None, flag | None).

    Flags: missing_timestamp, malformed_timestamp, assumed_timezone, unknown_timezone_assumed_utc.
    Epoch seconds/ms/us/ns, ISO-8601 (with Z or offsets) and common date strings are accepted.
    """
    if value is None:
        return None, "missing_timestamp"
    if isinstance(value, bool):
        return None, "malformed_timestamp"
    if isinstance(value, datetime):
        dtv = value
    elif isinstance(value, (int, float)):
        return _from_epoch(float(value))
    else:
        s = str(value).strip()
        if s.lower() in _PLACEHOLDERS:
            return None, "missing_timestamp"
        if re.fullmatch(r"-?\d+(\.\d+)?", s):
            return _from_epoch(float(s))
        if not _DATE_RE.search(s):
            return None, "malformed_timestamp"
        try:
            dtv = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            try:
                dtv = dtparser.parse(s)
            except (ValueError, OverflowError, TypeError):
                return None, "malformed_timestamp"
    flag = None
    if dtv.tzinfo is None:
        tz = _tz(assume_tz)
        if tz is None:
            tz, flag = timezone.utc, "unknown_timezone_assumed_utc"
        else:
            flag = "assumed_timezone"
        dtv = dtv.replace(tzinfo=tz)
    out = dtv.astimezone(timezone.utc)
    if not (1990 <= out.year <= 2100):
        return None, "malformed_timestamp"
    return out, flag


# --------------------------------------------------------------------------- readers
def load_bytes(content: Union[bytes, str, Path]) -> bytes:
    if isinstance(content, Path):
        return content.read_bytes()
    if isinstance(content, str):
        return content.encode("utf-8")
    return content


def read_records(content: Union[bytes, str, Path], filename: str) -> Tuple[List[dict], List[IngestError]]:
    """Parse CSV / JSON / JSON-lines into raw records. Each record gets a ``_row`` index."""
    errors: List[IngestError] = []
    text = load_bytes(content).decode("utf-8-sig", errors="replace")
    if not text.strip():
        errors.append(IngestError(filename, None, "error", "empty_file", "File is empty"))
        return [], errors
    low = filename.lower()
    if low.endswith((".json", ".jsonl", ".ndjson")):
        records = _read_json(text, filename, errors)
    else:
        records = _read_csv(text, filename, errors)
    return records, errors


def _read_json(text: str, filename: str, errors: List[IngestError]) -> List[dict]:
    text = text.strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        records: List[dict] = []
        for i, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(IngestError(filename, i, "error", "invalid_json", f"Line is not valid JSON: {exc.msg}"))
                records.append({"_row": i, "_raw": line, "_malformed": "invalid_json"})
                continue
            if isinstance(obj, dict):
                obj["_row"] = i
                records.append(obj)
            else:
                records.append({"_row": i, "_raw": line, "_malformed": "not_an_object"})
        return records
    if isinstance(data, dict):
        for key in ("events", "records", "logs", "data", "items"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        data = [data]
    out = []
    for i, item in enumerate(data, 1):
        if isinstance(item, dict):
            rec = dict(item)
            rec["_row"] = i
            out.append(rec)
        else:
            errors.append(IngestError(filename, i, "error", "not_an_object", "JSON array item is not an object"))
            out.append({"_row": i, "_raw": json.dumps(item, default=str), "_malformed": "not_an_object"})
    return out


def _detect_dialect(text: str):
    """Pick the delimiter from the header line only (command lines in the body often contain commas)."""
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    counts = {d: first.count(d) for d in (",", ";", chr(9), "|")}
    best = max(counts, key=counts.get)
    if counts[best] == 0:
        return csv.excel

    class _Dialect(csv.excel):
        delimiter = best

    return _Dialect


def _read_csv(text: str, filename: str, errors: List[IngestError]) -> List[dict]:
    try:
        dialect = _detect_dialect(text)
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect, restkey="_extra")
    records = []
    for i, row in enumerate(reader, 1):
        if not any(v not in (None, "") for k, v in row.items() if k != "_extra"):
            continue  # fully blank line
        if "_extra" in row:
            errors.append(IngestError(filename, i, "warning", "extra_fields",
                                      f"Row has {len(row['_extra'])} more value(s) than header columns"))
        row["_row"] = i
        records.append(row)
    return records


# --------------------------------------------------------------------------- field helpers
def _norm_key(k: str) -> str:
    return re.sub(r"[\s\-\.]+", "_", str(k).strip().lower())


def _clean(v: Any) -> Any:
    if v is None:
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v
    s = str(v).strip()
    return None if s.lower() in _PLACEHOLDERS else s


def _to_int(v: Any) -> Optional[int]:
    if v is None:
        return None
    try:
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return int(v)
        s = str(v).strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(float(s))
    except (ValueError, TypeError, OverflowError):
        return None


def _valid_ip(v: Any) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _basename(v: str) -> str:
    return re.split(r"[\\/]", v.strip())[-1].lower()


_OUTCOME = {
    "success": "success", "succeeded": "success", "ok": "success", "allowed": "success", "pass": "success",
    "true": "success", "1": "success", "4624": "success", "logon": "success",
    "failure": "failure", "failed": "failure", "fail": "failure", "denied": "failure", "error": "failure",
    "false": "failure", "0": "failure", "4625": "failure", "blocked": "failure",
}
_LOGON = {"interactive": 2, "network": 3, "batch": 4, "service": 5, "unlock": 7, "networkcleartext": 8,
          "newcredentials": 9, "remoteinteractive": 10, "rdp": 10, "cachedinteractive": 11}


def _logon_type(v: Any) -> Optional[int]:
    if v is None:
        return None
    i = _to_int(v) if not isinstance(v, str) or v.strip().lstrip("-").isdigit() else None
    if i is not None:
        return i
    return _LOGON.get(re.sub(r"[\s_\-]", "", str(v).lower()))


# --------------------------------------------------------------------------- source type detection
def detect_source_type(filename: str, columns: Iterable[str]) -> Optional[str]:
    canon = {_LOOKUP.get(_norm_key(c)) for c in columns if not str(c).startswith("_")}
    canon.discard(None)
    if "domain" in canon:
        return "dns"
    if "process_name" in canon:
        return "process"
    if "destination_ip" in canon and ({"source_ip", "destination_port", "bytes_out"} & canon):
        return "network"
    if "username" in canon and "event_outcome" in canon:
        return "auth"
    low = filename.lower()
    for t, hints in (("network", ("network", "netflow", "conn", "flow")),
                     ("process", ("process", "proc", "endpoint", "sysmon", "edr")),
                     ("dns", ("dns",)),
                     ("auth", ("auth", "logon", "login", "security"))):
        if any(h in low for h in hints):
            return t
    return None


# --------------------------------------------------------------------------- record -> Event
def _gen_id(source_type: str, filename: str, row: int) -> str:
    prefix = {"auth": "AUTH", "dns": "DNS", "process": "PROC", "network": "NET"}.get(source_type, "EVT")
    tag = hashlib.sha1(filename.encode()).hexdigest()[:4]
    return f"{prefix}-{tag}-{row:06d}"


def parse_records(records: List[dict], source_type: Optional[str], source_file: str,
                  cfg: Optional[Config] = None) -> Tuple[List[Event], List[IngestError]]:
    cfg = cfg or Config()
    events: List[Event] = []
    errors: List[IngestError] = []
    stype = source_type if source_type in S.SOURCE_TYPES else S.UNKNOWN
    required = S.REQUIRED.get(stype, [])

    present = set()
    for rec in records:
        for k, v in rec.items():
            if not str(k).startswith("_") and _clean(v) is not None:
                ck = _LOOKUP.get(_norm_key(k))
                if ck:
                    present.add(ck)
    for col in required:
        if col not in present:
            errors.append(IngestError(source_file, None, "error", "missing_column",
                                      f"Required field '{col}' not found in any record of this {stype} file"))

    capped = False

    def add_err(row, sev, code, msg):
        nonlocal capped
        if len([e for e in errors if e.row is not None]) >= MAX_ERRORS_PER_FILE:
            capped = True
            return
        errors.append(IngestError(source_file, row, sev, code, msg))

    for idx, rec in enumerate(records, 1):
        row = rec.get("_row", idx)
        flags: List[str] = []
        raw = {k: v for k, v in rec.items() if k != "_row"}
        raw_json = json.dumps(raw, default=str, ensure_ascii=False, sort_keys=True)
        if rec.get("_malformed"):
            flags.append(f"malformed_record:{rec['_malformed']}")
            events.append(Event(event_id=_gen_id(stype, source_file, row), timestamp=None, host_id=None,
                                username=None, event_type=S.UNKNOWN, raw_event=raw_json,
                                source_file=source_file, source_type=stype, quality_flags=flags))
            continue

        canon: dict = {}
        for k, v in rec.items():
            if str(k).startswith("_"):
                continue
            ck = _LOOKUP.get(_norm_key(k))
            if ck and ck not in canon:
                cv = _clean(v)
                if cv is not None:
                    canon[ck] = cv

        ts, tflag = normalize_timestamp(canon.get("timestamp"), cfg.assume_tz)
        if is_ambiguous_date(canon.get("timestamp")):
            flags.append("ambiguous_date_order")
            add_err(row, "warning", "ambiguous_date_order",
                    f"Timestamp {canon.get('timestamp')!r} could be day-first or month-first; month-first was assumed")
        if tflag:
            flags.append(tflag)
            if tflag in ("missing_timestamp", "malformed_timestamp"):
                add_err(row, "error", tflag, f"Timestamp {'missing' if tflag.startswith('missing') else 'could not be parsed'}"
                        f" (value={canon.get('timestamp')!r}); event kept without a time position")

        def ip_field(name: str) -> Optional[str]:
            if name not in canon:
                return None
            ip = _valid_ip(canon[name])
            if ip is None:
                flags.append(f"invalid_{name}")
                add_err(row, "warning", f"invalid_{name}", f"{name} value {canon[name]!r} is not a valid IP address")
            return ip

        def int_field(name: str) -> Optional[int]:
            if name not in canon:
                return None
            iv = _to_int(canon[name])
            if iv is None:
                flags.append(f"invalid_{name}")
                add_err(row, "warning", f"invalid_{name}", f"{name} value {canon[name]!r} is not an integer")
            return iv

        outcome = None
        if "event_outcome" in canon:
            outcome = _OUTCOME.get(str(canon["event_outcome"]).strip().lower())
            if outcome is None:
                outcome = "unknown"
                flags.append("unrecognised_outcome")
                add_err(row, "warning", "unrecognised_outcome", f"Outcome {canon['event_outcome']!r} not recognised")

        if stype == "auth":
            etype = {"success": S.AUTH_SUCCESS, "failure": S.AUTH_FAILURE}.get(outcome, S.AUTH_UNKNOWN)
        elif stype == "dns":
            etype = S.DNS_QUERY
        elif stype == "process":
            etype = S.PROCESS_START
        elif stype == "network":
            etype = S.NETWORK_CONN
        else:
            etype = S.UNKNOWN
            flags.append("unclassified_source")

        for col in required:
            if col != "timestamp" and col not in canon:
                flags.append(f"missing_{col}")
                add_err(row, "warning", f"missing_{col}", f"Required field '{col}' is empty in this record")

        pname = _basename(str(canon["process_name"])) if "process_name" in canon else None
        ppname = _basename(str(canon["parent_process_name"])) if "parent_process_name" in canon else None
        dom = str(canon["domain"]).strip().lower().rstrip(".") if "domain" in canon else None
        eid = str(canon["event_id"]) if "event_id" in canon else _gen_id(stype, source_file, row)

        events.append(Event(
            event_id=eid, timestamp=ts,
            host_id=str(canon["host_id"]) if "host_id" in canon else None,
            username=str(canon["username"]) if "username" in canon else None,
            event_type=etype,
            source_ip=ip_field("source_ip"), destination_ip=ip_field("destination_ip"),
            destination_host=str(canon["destination_host"]) if "destination_host" in canon else None,
            process_id=int_field("process_id"), parent_process_id=int_field("parent_process_id"),
            process_name=pname, domain=dom, event_outcome=outcome,
            raw_event=raw_json, source_file=source_file, source_type=stype,
            logon_type=_logon_type(canon.get("logon_type")),
            command_line=str(canon["command_line"]) if "command_line" in canon else None,
            parent_process_name=ppname,
            destination_port=int_field("destination_port"),
            protocol=str(canon["protocol"]).lower() if "protocol" in canon else None,
            bytes_out=int_field("bytes_out"), answer_ip=ip_field("answer_ip"),
            quality_flags=flags,
        ))
    if capped:
        errors.append(IngestError(source_file, None, "info", "error_cap",
                                  f"Only the first {MAX_ERRORS_PER_FILE} row-level problems are listed; "
                                  f"all affected events still carry quality_flags"))
    return events, errors


def ingest_files(items: List[Tuple[str, Union[bytes, str, Path]]], cfg: Optional[Config] = None,
                 type_overrides: Optional[dict] = None) -> IngestResult:
    """Ingest several (filename, content) pairs; returns events, errors and a per-file summary."""
    cfg = cfg or Config()
    type_overrides = type_overrides or {}
    result = IngestResult()
    seen_ids = set()
    for filename, content in items:
        records, errs = read_records(content, filename)
        cols = set()
        for r in records:
            cols.update(k for k in r.keys() if not str(k).startswith("_"))
        stype = type_overrides.get(filename) or detect_source_type(filename, cols)
        if stype is None and records:
            errs.append(IngestError(filename, None, "error", "unknown_source_type",
                                    "Could not determine telemetry type; rows kept as unclassified events"))
        events, perrs = parse_records(records, stype, filename, cfg)
        for e in events:
            if e.event_id in seen_ids:
                n = 2
                while f"{e.event_id}-dup{n}" in seen_ids:
                    n += 1
                perrs.append(IngestError(filename, None, "warning", "duplicate_event_id",
                                         f"event_id {e.event_id} already used; renamed {e.event_id}-dup{n}"))
                e.event_id = f"{e.event_id}-dup{n}"
                e.quality_flags.append("duplicate_event_id")
            seen_ids.add(e.event_id)
        result.events.extend(events)
        allerr = errs + perrs
        result.errors.extend(allerr)
        result.files.append({
            "file": filename, "source_type": stype or "unknown", "rows": len(records),
            "events": len(events),
            "flagged_events": sum(1 for e in events if any(f not in ("assumed_timezone",) for f in e.quality_flags)),
            "errors": sum(1 for e in allerr if e.severity == "error"),
            "warnings": sum(1 for e in allerr if e.severity == "warning"),
        })
    return result
