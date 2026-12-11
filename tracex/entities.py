"""Entity resolution: hosts, users, IPs, domains, assets."""
from __future__ import annotations

import csv
import io
import ipaddress
from collections import defaultdict
from functools import lru_cache
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Union

from .config import Config
from .ingest import _norm_key, load_bytes
from . import schema as S
from .schema import Event

SENSOR_MIN_SOURCE_IPS = 3   # a reporter that logs >=3 distinct internal source IPs is treated as a sensor


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_loopback(ip: Optional[str]) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


@lru_cache(maxsize=32)
def _networks(nets: tuple):
    return tuple(ipaddress.ip_network(n) for n in nets)


def is_internal(ip: Optional[str], cfg: Config) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in net for net in _networks(tuple(cfg.internal_networks)))


def normalize_host(value: Optional[str]) -> Optional[str]:
    """'ws-alice-01.corp.example.test' -> 'WS-ALICE-01'; IPs are left untouched."""
    if value is None:
        return None
    s = str(value).strip().rstrip(".")
    if not s:
        return None
    if is_ip(s):
        return s
    return s.split(".")[0].upper()


def normalize_user(value: Optional[str]) -> Optional[str]:
    """'CORP\\Alice', 'alice@corp.example.test' and 'ALICE' all resolve to 'alice'."""
    if value is None:
        return None
    s = str(value).strip().lower()
    if "\\" in s:
        s = s.split("\\")[-1]
    if "@" in s:
        s = s.split("@")[0]
    return s or None


def normalize_domain(value: Optional[str]) -> Optional[str]:
    return str(value).strip().lower().rstrip(".") if value else None


def classify_user(user: Optional[str], cfg: Config) -> str:
    if not user:
        return "unknown"
    if user.endswith("$"):
        return "machine"
    if user.startswith(tuple(cfg.service_account_prefixes)):
        return "service"
    return "human"


@dataclass
class Asset:
    host_id: str
    ips: List[str] = field(default_factory=list)
    role: str = "unknown"
    criticality: Optional[float] = None
    fqdn: Optional[str] = None
    owner: Optional[str] = None


_ASSET_ALIASES = {
    "host_id": ["host_id", "host", "hostname", "name", "asset"],
    "ip": ["ip", "ips", "ip_address", "ipaddress", "address"],
    "role": ["role", "type", "asset_type"],
    "criticality": ["criticality", "criticality_score", "tier", "importance"],
    "fqdn": ["fqdn", "dns_name"],
    "owner": ["owner", "user", "primary_user"],
}


def load_assets(content: Union[bytes, str, Path]) -> List[Asset]:
    """Parse an assets CSV (host_id, ip, role, criticality 1-5, fqdn, owner). Bad rows are skipped."""
    text = load_bytes(content).decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    lut = {a: c for c, al in _ASSET_ALIASES.items() for a in al}
    assets: List[Asset] = []
    for row in reader:
        c = {}
        for k, v in row.items():
            ck = lut.get(_norm_key(k)) if k else None
            if ck and v and v.strip():
                c.setdefault(ck, v.strip())
        host = normalize_host(c.get("host_id"))
        if not host:
            continue
        ips = [i.strip() for i in c.get("ip", "").replace("|", ";").replace(",", ";").split(";")
               if i.strip() and is_ip(i.strip())]
        crit = None
        if "criticality" in c:
            try:
                crit = float(c["criticality"])
            except ValueError:
                crit = None
        assets.append(Asset(host, ips, c.get("role", "unknown").lower(), crit,
                            c.get("fqdn", "").lower() or None,
                            normalize_user(c.get("owner"))))
    return assets


class EntityResolver:
    """Maps names/IPs to canonical host IDs. Asset inventory is authoritative; IPs are otherwise
    learned from network telemetry only when unambiguous (ambiguous/shared IPs stay unresolved)."""

    def __init__(self, assets: Optional[Iterable[Asset]] = None, cfg: Optional[Config] = None):
        self.cfg = cfg or Config()
        self.assets: Dict[str, Asset] = {a.host_id: a for a in (assets or [])}
        self._ip_host: Dict[str, str] = {}
        self._asset_ips: Set[str] = set()
        self._learned: Dict[str, Set[str]] = defaultdict(set)
        self.ambiguous_ips: Set[str] = set()
        self.reporting_hosts: Set[str] = set()
        self._alias: Dict[str, str] = {}
        for a in self.assets.values():
            for ip in a.ips:
                self._ip_host[ip] = a.host_id
                self._asset_ips.add(ip)
            if a.fqdn:
                self._alias[a.fqdn] = a.host_id

    # ------------------------------------------------------------------ learning
    def learn(self, events: Iterable[Event]) -> None:
        by_reporter: Dict[str, Set[str]] = defaultdict(set)
        for e in events:
            h = normalize_host(e.host_id)
            if h and not is_ip(h):
                self.reporting_hosts.add(h)
            if e.event_type == S.NETWORK_CONN and h and e.source_ip and is_internal(e.source_ip, self.cfg):
                by_reporter[h].add(e.source_ip)
        cand: Dict[str, Set[str]] = defaultdict(set)
        for h, ips in by_reporter.items():
            if len(ips) >= SENSOR_MIN_SOURCE_IPS:
                continue  # looks like a sensor reporting for many hosts, not a host reporting itself
            for ip in ips:
                cand[ip].add(h)
        for ip, hosts in cand.items():
            if ip in self._asset_ips:
                continue
            if len(hosts) == 1:
                host = next(iter(hosts))
                self._ip_host[ip] = host
                self._learned[host].add(ip)
            else:
                self.ambiguous_ips.add(ip)

    # ------------------------------------------------------------------ lookups
    def canonical_host(self, name: Optional[str]) -> Optional[str]:
        if name is None:
            return None
        s = str(name).strip().rstrip(".").lower()
        if s in self._alias:
            return self._alias[s]
        return normalize_host(name)

    def host_for_ip(self, ip: Optional[str]) -> Optional[str]:
        if not ip or ip in self.ambiguous_ips:
            return None
        return self._ip_host.get(ip)

    def ips_for_host(self, host: Optional[str]) -> List[str]:
        out: List[str] = []
        if host in self.assets:
            out.extend(self.assets[host].ips)
        out.extend(sorted(self._learned.get(host, ())))
        return list(dict.fromkeys(out))

    def has_telemetry(self, host: str) -> bool:
        return host in self.reporting_hosts

    def role(self, host: Optional[str]) -> str:
        a = self.assets.get(host) if host else None
        return a.role if a else "unknown"

    def criticality(self, host: Optional[str]) -> Optional[float]:
        a = self.assets.get(host) if host else None
        return a.criticality if a else None

    def all_hosts(self) -> List[str]:
        hs = set(self.assets) | set(self.reporting_hosts) | set(self._ip_host.values())
        return sorted(h for h in hs if h and not is_ip(h))

    # ------------------------------------------------------------------ event normalisation
    def resolve_events(self, events: Iterable[Event]) -> List[Event]:
        events = list(events)
        self.learn(events)
        for e in events:
            e.host_id = self.canonical_host(e.host_id)
            e.username = normalize_user(e.username)
            e.domain = normalize_domain(e.domain)
            if e.destination_host:
                e.destination_host = self.canonical_host(e.destination_host)
            elif e.destination_ip:
                e.destination_host = self.host_for_ip(e.destination_ip)
            if e.event_type in (S.AUTH_SUCCESS, S.AUTH_FAILURE, S.AUTH_UNKNOWN):
                e.source_host = self.host_for_ip(e.source_ip)
            elif e.event_type == S.NETWORK_CONN:
                e.source_host = self.host_for_ip(e.source_ip) or e.host_id
        return events
