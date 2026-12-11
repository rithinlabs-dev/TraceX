"""Normalised event schema and column-alias tables."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional

from .util import iso

AUTH_SUCCESS = "auth_success"
AUTH_FAILURE = "auth_failure"
AUTH_UNKNOWN = "auth_unknown"
DNS_QUERY = "dns_query"
PROCESS_START = "process_start"
NETWORK_CONN = "network_connection"
UNKNOWN = "unknown"

SOURCE_TYPES = ("auth", "dns", "process", "network")

# Fields required (as columns) per source type. Missing columns are reported, never fatal.
REQUIRED = {
    "auth": ["timestamp", "host_id", "username", "event_outcome"],
    "dns": ["timestamp", "host_id", "domain"],
    "process": ["timestamp", "host_id", "process_name"],
    "network": ["timestamp", "host_id", "source_ip", "destination_ip"],
}

# canonical name -> accepted aliases (lower-cased, separators collapsed to '_')
ALIASES = {
    "event_id": ["event_id", "id", "record_id", "eventrecordid", "event_record_id"],
    "timestamp": ["timestamp", "time", "ts", "@timestamp", "datetime", "event_time", "eventtime",
                  "timecreated", "time_created", "date_time"],
    "host_id": ["host_id", "host", "hostname", "computer", "computername", "computer_name",
                "device", "device_name", "agent_host"],
    "username": ["username", "user", "user_name", "account", "accountname", "account_name",
                 "subjectusername", "targetusername"],
    "source_ip": ["source_ip", "src_ip", "src", "ip_address", "ipaddress", "client_ip", "sourceaddress"],
    "destination_ip": ["destination_ip", "dest_ip", "dst_ip", "dst", "destinationaddress", "remote_ip"],
    "destination_host": ["destination_host", "dest_host", "dst_host", "target_host", "targetserver"],
    "process_id": ["process_id", "pid", "processid", "newprocessid"],
    "parent_process_id": ["parent_process_id", "ppid", "parent_pid", "parentprocessid"],
    "process_name": ["process_name", "process", "image", "newprocessname", "exe", "process_image"],
    "parent_process_name": ["parent_process_name", "parent_process", "parent_image", "parentimage",
                            "parentprocessname"],
    "command_line": ["command_line", "cmdline", "commandline", "cmd", "process_command_line"],
    "domain": ["domain", "query", "query_name", "qname", "dns_query", "queryname"],
    "answer_ip": ["answer_ip", "answer", "resolved_ip", "response_ip", "dns_answer"],
    "event_outcome": ["event_outcome", "outcome", "status", "result", "logon_result"],
    "logon_type": ["logon_type", "logontype", "logon_method"],
    "destination_port": ["destination_port", "dst_port", "dest_port", "dport", "port", "remote_port"],
    "protocol": ["protocol", "proto", "transport"],
    "bytes_out": ["bytes_out", "bytes_sent", "orig_bytes", "out_bytes", "bytes"],
}


@dataclass
class Event:
    # ---- required normalised schema
    event_id: str
    timestamp: Optional[datetime]
    host_id: Optional[str]
    username: Optional[str]
    event_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_host: Optional[str] = None
    process_id: Optional[int] = None
    parent_process_id: Optional[int] = None
    process_name: Optional[str] = None
    domain: Optional[str] = None
    event_outcome: Optional[str] = None
    raw_event: str = ""
    source_file: str = ""
    # ---- extension fields (all optional)
    source_type: str = UNKNOWN
    source_host: Optional[str] = None
    logon_type: Optional[int] = None
    command_line: Optional[str] = None
    parent_process_name: Optional[str] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    bytes_out: Optional[int] = None
    answer_ip: Optional[str] = None
    quality_flags: List[str] = field(default_factory=list)

    def to_row(self) -> dict:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}  # type: ignore[attr-defined]
        d["timestamp"] = iso(self.timestamp)
        d["quality_flags"] = ";".join(self.quality_flags)
        return d
