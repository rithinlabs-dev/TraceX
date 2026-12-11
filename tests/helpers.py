"""Shared test helpers: build small event sets directly (no files)."""
from datetime import datetime, timedelta, timezone

from tracex import schema as S
from tracex.entities import Asset
from tracex.schema import Event

T0 = datetime(2026, 3, 10, 9, 0, tzinfo=timezone.utc)
ASSETS = [Asset("HOST-A", ["10.0.0.1"], "workstation", 2), Asset("HOST-B", ["10.0.0.2"], "server", 4),
          Asset("HOST-C", ["10.0.0.3"], "server", 5), Asset("HOST-D", ["10.0.0.4"], "workstation", 2)]


def ev(i, t_off, etype, host, **kw):
    return Event(event_id=i, timestamp=T0 + timedelta(seconds=t_off), host_id=host, username=kw.pop("username", None),
                 event_type=etype, source_type=kw.pop("source_type", "auth"), **kw)


def logon(i, t, dst, user, src_ip, ok=True, ltype=3):
    return ev(i, t, S.AUTH_SUCCESS if ok else S.AUTH_FAILURE, dst, username=user, source_ip=src_ip, logon_type=ltype,
              event_outcome="success" if ok else "failure")


def flow(i, t, rep, src_ip, dst_ip, port, nbytes=0):
    return ev(i, t, S.NETWORK_CONN, rep, source_ip=src_ip, destination_ip=dst_ip, destination_port=port,
              bytes_out=nbytes, protocol="tcp", source_type="network")


def proc(i, t, host, name, parent=None, pid=None, ppid=None, cmd=None, user=None):
    return ev(i, t, S.PROCESS_START, host, username=user, process_name=name, parent_process_name=parent,
              process_id=pid, parent_process_id=ppid, command_line=cmd, source_type="process")


def dns(i, t, host, domain, answer=None, user=None):
    return ev(i, t, S.DNS_QUERY, host, username=user, domain=domain, answer_ip=answer, source_type="dns")
