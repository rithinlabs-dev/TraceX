"""Central, serialisable configuration for every tunable threshold."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
SAMPLE_DIR = DATA_DIR / "sample"
MAPPING_PATH = DATA_DIR / "attack_mapping.json"


def _lateral_weights() -> dict:
    return {
        "remote_logon": 0.10,
        "admin_port_connection": 0.15,
        "novel_edge": 0.25,
        "service_account_from_workstation": 0.20,
        "source_tainted": 0.25,
        "remote_exec_artifact": 0.25,
        "network_corroboration": 0.10,
        "credential_continuity": 0.25,
        "followup_process_on_destination": 0.10,
        "off_hours": 0.05,
        "prior_failed_attempts": 0.10,
        "failed_burst": 0.20,
    }


def _risk_weights() -> dict:
    return {
        "direct_connectivity": 0.30,
        "suspicious_auth": 0.20,
        "graph_proximity": 0.15,
        "identity_reach": 0.15,
        "asset_criticality": 0.20,
    }


@dataclass
class Config:
    # --- ingestion
    assume_tz: str = "UTC"                 # zone applied to timestamps that carry no offset
    # --- correlation windows (seconds)
    correlation_window_s: int = 300        # auth <-> network corroboration (+/-)
    identity_window_s: int = 1800          # user activity on the source host before a remote logon
    remote_exec_window_s: int = 180        # process activity on destination after a remote logon
    netonly_followup_window_s: int = 600   # destination activity after a network-only hop
    dns_conn_window_s: int = 300           # DNS answer -> connection
    pid_reuse_window_s: int = 86400        # max age of a parent process start event
    chain_window_s: int = 3600             # alert-to-alert chaining
    # --- baseline / novelty
    baseline_min_hours: float = 24.0       # first N hours of data form the baseline
    # --- detectors
    beacon_min_events: int = 6
    beacon_max_cv: float = 0.30            # robust coefficient of variation of query intervals
    rare_domain_max_hosts: int = 1
    failed_burst_min: int = 4
    failed_burst_window_s: int = 600
    large_transfer_bytes: int = 50_000_000
    # --- lateral movement scoring
    alert_threshold: float = 0.50
    confirm_threshold: float = 0.70
    alert_merge_window_s: int = 900
    business_tz: str = "UTC"
    business_hours: tuple = (7, 19)
    business_days: tuple = (0, 1, 2, 3, 4, 5, 6)   # weekday numbers (Mon=0) counted as business days; default = every day (unchanged behaviour)
    service_account_prefixes: tuple = ("svc_", "svc-", "sa_")
    admin_ports: tuple = (22, 135, 445, 3389, 5985, 5986)
    sensitive_ports: tuple = (22, 88, 135, 389, 445, 636, 1433, 1521, 3306, 3389, 5432, 5985, 5986)
    infrastructure_ports: tuple = (53, 88, 123, 389, 636)   # DNS / Kerberos / NTP / LDAP: routine domain-infrastructure traffic
    remote_exec_artifacts: tuple = ("psexesvc.exe", "paexec.exe", "remcom.exe")
    internal_networks: tuple = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    lateral_weights: dict = field(default_factory=_lateral_weights)
    # --- next-target risk
    risk_weights: dict = field(default_factory=_risk_weights)
    connectivity_saturation: float = 6.0
    failed_saturation: float = 5.0
    risk_top_n: int = 10
    infrastructure_port_factor: float = 1.0   # <1 down-weights hosts reached ONLY over infrastructure ports (1.0 = unchanged)
    # --- incidents
    suspected_only_incidents: bool = True     # False: an incident needs at least one confirmed/probable host
    allow_cdn_fallback: bool = True            # permit graph scripts to load from the public CDN when no local bundle exists

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        names = {f.name for f in fields(cls)}
        kw = {k: v for k, v in d.items() if k in names}
        for k in ("business_hours", "business_days", "infrastructure_ports", "service_account_prefixes", "admin_ports", "sensitive_ports",
                  "remote_exec_artifacts", "internal_networks"):
            if k in kw:
                kw[k] = tuple(kw[k])
        return cls(**kw)
